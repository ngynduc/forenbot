from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator

from forenbot.errors import ForenbotError


class LabQuestion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    prompt: str = Field(min_length=1, max_length=20_000)
    format: str = Field(default="", max_length=2_000)


class LabInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=500)
    description: str = Field(default="", max_length=100_000)
    questions: list[LabQuestion] = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def unique_question_ids(self):
        ids = [question.id for question in self.questions]
        if len(ids) != len(set(ids)):
            raise ValueError("question IDs must be unique")
        return self


def load_lab_info(path: Path) -> LabInfo:
    try:
        raw = path.read_text(encoding="utf-8")
        return LabInfo.model_validate_json(raw)
    except (OSError, UnicodeError, ValueError) as exc:
        raise ForenbotError(
            "Lab info must be valid UTF-8 JSON matching examples/lab-info.example.json"
        ) from exc


def answer_export(store, run_id: str, lab: LabInfo) -> dict:
    submissions = store.records(run_id, "submission")
    observations = {item["id"]: item["data"] for item in store.records(run_id, "observation")}
    answers = []
    for question in lab.questions:
        matches = [
            item
            for item in submissions
            if item["data"]["question_id"] == question.id and item["data"]["status"] == "proposed"
        ]
        if not matches:
            answers.append(
                {
                    "question_id": question.id,
                    "prompt": question.prompt,
                    "format": question.format,
                    "status": "unresolved",
                }
            )
            continue
        proposal = matches[-1]["data"]
        support = [observations[item] for item in proposal["observation_ids"]]
        answers.append(
            {
                "question_id": question.id,
                "prompt": question.prompt,
                "format": question.format,
                "status": "proposed",
                "answer": proposal["answer"],
                "reasoning": proposal["reasoning"],
                "observations": support,
            }
        )
    return {"title": lab.title, "description": lab.description, "answers": answers}

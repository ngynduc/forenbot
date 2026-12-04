from importlib.resources import files

from forenbot.actions import Actions, Decompile
from forenbot.model import SYSTEM, investigation_skills


class Sift:
    def execute(self, store, run_id, **kwargs):
        compile(kwargs["script"], "decompile", "exec")
        return kwargs


class Controller:
    sift = Sift()
    store = None
    run_id = "r"

    def remaining_command_time(self):
        return 60


def test_decompile_builds_script_with_quoted_inputs():
    actions = Actions.__new__(Actions)
    actions.c, actions.store, actions.run_id = Controller(), None, "r"
    args = {"path": "/work/a'\n.bin", "targets": ["x\"); import os #"]}
    script = actions.decompile(Decompile(**args))["script"]
    assert script.startswith(f"SAMPLE = {args['path']!r}\nTARGETS = {args['targets']!r}\n")
    assert files("forenbot").joinpath("ghidra_decompile.py").is_file()


def test_prompt_carries_no_answers_from_a_solved_lab():
    prompt = (SYSTEM + investigation_skills()).lower()
    for literal in ("rstrtmgr", "systemfunction036", "406d1388", "nt3rlock", "chc_hash",
                    "ransom", ".onion", "hive0163", "byovd", "78 9c"):
        assert literal not in prompt, literal

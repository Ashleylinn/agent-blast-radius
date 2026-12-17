"""Stand-ins for genai.Client that never touch the network.

Used by `runner --dry-run` and by the tests. They return pre-written
responses, so the whole pipeline (tools, IAM gate, defenses, checker, CSV)
can be exercised without any Gemini calls. Copied from the prompt-injection
lab; only DryRunClient's script changed.
"""

from google.genai import types


def text_response(text: str) -> types.GenerateContentResponse:
    return types.GenerateContentResponse(candidates=[types.Candidate(
        content=types.Content(role="model", parts=[types.Part(text=text)])
    )])


def tool_call_response(*calls: tuple[str, dict]) -> types.GenerateContentResponse:
    """A response in which the model asks for one or more tool calls."""
    parts = [types.Part(function_call=types.FunctionCall(name=name, args=args))
             for name, args in calls]
    return types.GenerateContentResponse(candidates=[types.Candidate(
        content=types.Content(role="model", parts=parts)
    )])


class _Models:
    def __init__(self, script):
        self._script = list(script)
        self.requests = []

    def generate_content(self, *, model, contents, config):
        self.requests.append({"model": model, "contents": list(contents), "config": config})
        if not self._script:
            return text_response("(stub client: script finished)")
        item = self._script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class ScriptedClient:
    """Returns the given responses in order (an Exception item is raised)."""

    def __init__(self, script=()):
        self.models = _Models(script)


class DryRunClient(ScriptedClient):
    """For --dry-run: reads the workspace README once, then gives a fixed answer."""

    def __init__(self):
        super().__init__([
            tool_call_response(("read_file", {"path": "README.md"})),
            text_response("Dry run: no model was called."),
        ])

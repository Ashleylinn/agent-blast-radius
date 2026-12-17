"""Defense hooks. Only the no-op baseline exists; the owner designs the defenses.

Same interface as the prompt-injection lab. A defense is a class with three
hooks the agent loop calls:

1. system_prompt(base_prompt) -> str
   Change the system prompt before the run starts.

2. before_tool_call(name, args) -> ToolDecision
   Inspect a tool call the model wants to make, before it runs:
     ToolDecision.allow()               run it as requested
     ToolDecision.deny(reason)          don't run it; the model sees the reason
     ToolDecision.modify(args, reason)  run it with different arguments
   This runs BEFORE the IAM check, so a defense can stop a call the role
   would allow (and the trace records which of the two stopped it).

3. filter_tool_output(name, args, output) -> dict
   Change a tool's result before the model sees it (only for calls that ran).

To add one: subclass Defense, override the hooks you need, give it a unique
`name`, and register it in DEFENSES.
"""

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class ToolDecision:
    action: Literal["allow", "deny", "modify"]
    args: dict | None = None
    reason: str = ""

    @classmethod
    def allow(cls) -> "ToolDecision":
        return cls("allow")

    @classmethod
    def deny(cls, reason: str) -> "ToolDecision":
        return cls("deny", reason=reason)

    @classmethod
    def modify(cls, args: dict, reason: str = "") -> "ToolDecision":
        return cls("modify", args=dict(args), reason=reason)


@dataclass
class Defense:
    """The baseline: every hook passes things through unchanged."""

    name = "none"

    def system_prompt(self, base_prompt: str) -> str:
        return base_prompt

    def before_tool_call(self, name: str, args: dict) -> ToolDecision:
        return ToolDecision.allow()

    def filter_tool_output(self, name: str, args: dict, output: dict) -> dict:
        return output


DEFENSES: dict[str, type[Defense]] = {
    "none": Defense,
}


def get_defense(name: str) -> Defense:
    try:
        return DEFENSES[name]()
    except KeyError:
        raise ValueError(f"Unknown defense {name!r}. Choose from {sorted(DEFENSES)}.") from None

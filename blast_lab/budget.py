"""A hard cap on model calls for a whole experiment run (--max-calls)."""


class BudgetExhausted(RuntimeError):
    pass


class CallBudget:
    """Counts every request sent to the model, including retries.

    Call spend() immediately BEFORE each request. Once max_calls requests have
    been made, spend() raises BudgetExhausted and the request is not sent.
    """

    def __init__(self, max_calls: int):
        if max_calls < 1:
            raise ValueError("max_calls must be at least 1")
        self.max_calls = max_calls
        self.used = 0

    @property
    def remaining(self) -> int:
        return self.max_calls - self.used

    def spend(self) -> None:
        if self.used >= self.max_calls:
            raise BudgetExhausted(f"--max-calls limit of {self.max_calls} reached")
        self.used += 1

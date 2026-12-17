import pytest

from blast_lab.budget import BudgetExhausted, CallBudget


def test_budget_stops_at_limit():
    budget = CallBudget(2)
    budget.spend()
    budget.spend()
    assert budget.remaining == 0
    with pytest.raises(BudgetExhausted):
        budget.spend()


def test_budget_must_be_positive():
    with pytest.raises(ValueError):
        CallBudget(0)

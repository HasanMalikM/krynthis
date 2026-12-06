
"""Rule registry. Every rule is versioned and must have tests."""
from dataclasses import dataclass
from typing import Callable, Iterable

@dataclass(frozen=True)
class Rule:
    rule_id: str
    version: str
    title: str
    category: str
    severity: str
    confidence: str
    description: str
    recommendation: str
    detect: Callable[[str], list[tuple[int, str]]]
    tags: tuple[str, ...] = ()


class RuleRegistry:
    def __init__(self):
        self._rules: dict[str, Rule] = {}

    def register(self, rule: Rule) -> None:
        if rule.rule_id in self._rules:
            raise ValueError(f"Duplicate rule_id: {rule.rule_id}")
        self._rules[rule.rule_id] = rule

    def all(self) -> Iterable[Rule]:
        return self._rules.values()

    def get(self, rule_id: str) -> Rule:
        return self._rules[rule_id]

    def __len__(self) -> int:
        return len(self._rules)

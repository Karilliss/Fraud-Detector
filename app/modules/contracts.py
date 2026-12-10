from __future__ import annotations

from typing import Any, NotRequired, Protocol, TypedDict


class AnalysisContext(TypedDict, total=False):
    title: str
    text: str
    media: list[dict[str, Any]]
    metadata: dict[str, Any]
    behavior: dict[str, Any]
    rule_config: dict[str, Any]
    listing_url_analysis: dict[str, Any]


class AnalyzerResult(TypedDict):
    score: float
    risk_factors: list[str]
    details: dict[str, Any]
    risk_spans: NotRequired[list[dict[str, Any]]]


class AnalyzerPlugin(Protocol):
    name: str

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        ...


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, AnalyzerPlugin] = {}

    def register(self, plugin: AnalyzerPlugin) -> None:
        if plugin.name in self._plugins:
            raise ValueError(f"analyzer plugin already registered: {plugin.name}")
        self._plugins[plugin.name] = plugin

    def get(self, name: str) -> AnalyzerPlugin:
        try:
            return self._plugins[name]
        except KeyError as exc:
            raise KeyError(f"analyzer plugin is not registered: {name}") from exc

    def names(self) -> tuple[str, ...]:
        return tuple(self._plugins)



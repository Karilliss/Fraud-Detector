from __future__ import annotations

from app.modules.contracts import AnalysisContext, AnalyzerResult, PluginRegistry
from app.modules.cv import CVAnalyzer
from app.modules.metadata_behavior import MetadataBehaviorAnalyzer
from app.modules.nlp import NLPAnalyzer


class NLPPlugin:
    name = "nlp"

    def __init__(self) -> None:
        self.analyzer = NLPAnalyzer()

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        return self.analyzer.analyze(
            context.get("text", ""),
            title=context.get("title", ""),
            rule_config=context.get("rule_config", {}),
            listing_url_analysis=context.get("listing_url_analysis", {}),
        )


class CVPlugin:
    name = "cv"

    def __init__(self) -> None:
        self.analyzer = CVAnalyzer()

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        return self.analyzer.analyze(
            context.get("media", []),
            known_hashes=context.get("known_photo_hashes", []),
            trusted_image_analysis=context.get("trusted_image_analysis", []),
            listing_text="\n".join((context.get("title", ""), context.get("description", ""))).strip(),
            listing_title=context.get("title", ""),
            rule_config=context.get("rule_config", {}),
        )


class MetadataBehaviorPlugin:
    name = "metadata_behavior"

    def __init__(self) -> None:
        self.analyzer = MetadataBehaviorAnalyzer()

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        metadata = context.get("metadata", {})
        behavior = context.get("behavior", {})
        return self.analyzer.analyze(
            metadata=metadata,
            behavior=behavior,
            media=context.get("media", []),
            rule_config=context.get("rule_config", {}),
        )


def build_default_registry() -> PluginRegistry:
    registry = PluginRegistry()
    for plugin in (NLPPlugin(), CVPlugin(), MetadataBehaviorPlugin()):
        registry.register(plugin)
    return registry


analyzer_registry = build_default_registry()


__all__ = ["analyzer_registry", "build_default_registry", "NLPPlugin", "CVPlugin", "MetadataBehaviorPlugin"]
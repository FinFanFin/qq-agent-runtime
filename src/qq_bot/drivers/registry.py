"""模型驱动注册表：按配置名称构建 ModelDriver 实例并支持自定义扩展注册。"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable, Dict, Optional

from .anthropic_driver import AnthropicMessagesDriver
from .base import ModelDriver
from .openai_chat import OpenAIChatDriver
from .openai_responses import OpenAIResponsesDriver

if TYPE_CHECKING:
    from qq_bot.config import ModelEndpointConfig

DriverFactory = Callable[["ModelEndpointConfig"], ModelDriver]


class DriverRegistry:
    """可插拔模型驱动工厂注册表。"""

    def __init__(self) -> None:
        self._factories: Dict[str, DriverFactory] = {}
        self._instances: Dict[str, ModelDriver] = {}
        self.register("openai_chat", self._build_openai_chat)
        self.register("openai_responses", self._build_openai_responses)
        self.register("anthropic", self._build_anthropic)

    @staticmethod
    def _build_openai_chat(cfg: ModelEndpointConfig) -> ModelDriver:
        return OpenAIChatDriver(
            model=cfg.model,
            api_key=cfg.api_key,
            base_url=cfg.base_url,
            capabilities=cfg.capabilities,
            timeout_seconds=cfg.timeout_seconds,
        )

    @staticmethod
    def _build_openai_responses(cfg: ModelEndpointConfig) -> ModelDriver:
        return OpenAIResponsesDriver(
            model=cfg.model,
            api_key=cfg.api_key,
            base_url=cfg.base_url,
            capabilities=cfg.capabilities,
            timeout_seconds=cfg.timeout_seconds,
        )

    @staticmethod
    def _build_anthropic(cfg: ModelEndpointConfig) -> ModelDriver:
        return AnthropicMessagesDriver(
            model=cfg.model,
            api_key=cfg.api_key,
            base_url=cfg.base_url,
            capabilities=cfg.capabilities,
            timeout_seconds=cfg.timeout_seconds,
        )

    def register(self, driver_name: str, factory: DriverFactory) -> None:
        key = str(driver_name or "").strip().lower()
        if not key:
            raise ValueError("driver_name must not be empty")
        self._factories[key] = factory

    def set_instance(self, endpoint_name: str, driver: ModelDriver) -> None:
        """用于单测或自定义注入指定模型端点的 Driver 实例。"""
        self._instances[endpoint_name] = driver

    def get_or_create(self, cfg: ModelEndpointConfig) -> ModelDriver:
        if cfg.name in self._instances:
            return self._instances[cfg.name]
        factory = self._factories.get(cfg.driver.lower())
        if factory is None:
            from qq_bot.config import ConfigError

            raise ConfigError(f"Unsupported model driver: {cfg.driver!r}")
        instance = factory(cfg)
        self._instances[cfg.name] = instance
        return instance


def build_driver(
    cfg: ModelEndpointConfig,
    *,
    transport: Optional[Callable[[Dict[str, Any]], Any]] = None,
    client: Any = None,
) -> ModelDriver:
    dname = cfg.driver.lower()
    if dname == "openai_chat":
        return OpenAIChatDriver(
            model=cfg.model,
            api_key=cfg.api_key,
            base_url=cfg.base_url,
            capabilities=cfg.capabilities,
            timeout_seconds=cfg.timeout_seconds,
            client=client,
            transport=transport,
        )
    if dname == "openai_responses":
        return OpenAIResponsesDriver(
            model=cfg.model,
            api_key=cfg.api_key,
            base_url=cfg.base_url,
            capabilities=cfg.capabilities,
            timeout_seconds=cfg.timeout_seconds,
            client=client,
            transport=transport,
        )
    if dname == "anthropic":
        return AnthropicMessagesDriver(
            model=cfg.model,
            api_key=cfg.api_key,
            base_url=cfg.base_url,
            capabilities=cfg.capabilities,
            timeout_seconds=cfg.timeout_seconds,
            client=client,
            transport=transport,
        )
    from qq_bot.config import ConfigError

    raise ConfigError(f"Unsupported model driver: {cfg.driver!r}")

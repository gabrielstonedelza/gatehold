"""Talks to the AI provider. Nothing here is imported until a request is sent."""

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from gatehold.local import is_here
from gatehold.proxy.redact import Redactor
from gatehold.store.models import Provider

ADDRESSES = {
    Provider.ANTHROPIC: "https://api.anthropic.com",
    Provider.OPENAI: "https://api.openai.com",
}
PATHS = {Provider.ANTHROPIC: "/v1/messages", Provider.OPENAI: "/v1/responses"}
MAX_TOKENS = 16_000
SECONDS = 180

_EFFORT = (
    "claude-fable-5",
    "claude-opus-5",
    "claude-sonnet-5",
    "claude-haiku-5-5",
)
"""Models that can be told how much effort to make. Others refuse the setting."""
_FALLBACK = (
    "claude-fable-5-1",
    "claude-fable-5-2",
    "claude-opus-5",
    "claude-opus-5-5",
    "claude-sonnet-5-5",
)
"""Models that sometimes decline to discuss attacks, and can then hand over to another one."""
_FALLBACK_BETA = "server-side-fallback-2026-07-01"


class ProviderError(Exception):
    """In words for the person who asked."""


@dataclass(frozen=True)
class Answer:
    text: str
    model: str
    """The one that answered, which is not always the one that was asked."""


def build(
    provider: Provider,
    model: str,
    *,
    system: str,
    message: str,
    schema: dict[str, Any] | None,
    effort: str,
) -> dict[str, Any]:
    """The whole request, as it is shown to the person and then sent."""
    if provider is Provider.ANTHROPIC:
        output: dict[str, Any] = {}
        if model.startswith(_EFFORT):
            output["effort"] = effort
        if schema:
            output["format"] = {"type": "json_schema", "schema": schema}
        return {
            "model": model,
            "max_tokens": MAX_TOKENS,
            "system": system,
            "messages": [{"role": "user", "content": message}],
            **({"output_config": output} if output else {}),
            **({"fallbacks": "default"} if model in _FALLBACK else {}),
        }
    return {
        "model": model,
        "max_output_tokens": MAX_TOKENS,
        "instructions": system,
        "input": message,
        "store": False,
        **(
            {
                "text": {
                    "format": {
                        "type": "json_schema",
                        "name": "query",
                        "strict": True,
                        "schema": schema,
                    }
                }
            }
            if schema
            else {}
        ),
    }


def _said(text: object) -> str:
    """What the provider says about a problem, which can repeat parts of the request."""
    clean = " ".join(Redactor().text(str(text)).split())
    return clean[:300]


def _refuse(status: int, said: object) -> ProviderError:
    if status == 401:
        return ProviderError("The provider does not accept the API key.")
    if status == 403:
        return ProviderError("The API key may not be used for this.")
    if status == 404:
        return ProviderError("The provider does not know this model.")
    if status == 429:
        return ProviderError("The provider's limit has been reached. Try again later.")
    if status >= 500:
        return ProviderError("The provider has a problem of its own. Try again later.")
    return ProviderError(f"The provider refused the request: {_said(said)}")


_DECLINED = "The model declined to answer this."
_CUT = "The answer became too long and was cut off. Try a smaller case, or another model."
_UNREACHABLE = "The provider could not be reached."


def _by_proxy(address: str) -> bool:
    """Whether a proxy in the environment may be used. It would take what is meant for this
    computer to another one."""
    return not is_here(urlsplit(address).hostname or "")


async def ask(provider: Provider, address: str, key: str, body: dict[str, Any]) -> Answer:
    if provider is Provider.ANTHROPIC:
        return await _anthropic(address, key, body)
    return await _openai(address, key, body)


async def _anthropic(address: str, key: str, body: dict[str, Any]) -> Answer:
    import anthropic

    betas = [_FALLBACK_BETA] if "fallbacks" in body else []
    # Everything that the library could otherwise take from the environment is given here.
    async with anthropic.AsyncAnthropic(
        api_key=key,
        base_url=address,
        timeout=SECONDS,
        max_retries=1,
        # A redirect could take the record to another computer.
        http_client=anthropic.DefaultAsyncHttpxClient(
            follow_redirects=False, trust_env=_by_proxy(address)
        ),
    ) as client:
        try:
            response = await client.beta.messages.create(  # type: ignore[call-overload]
                **body,
                **({"betas": betas} if betas else {}),
                # The library likes to describe the computer that it runs on.
                extra_headers={
                    name: anthropic.omit
                    for name in (
                        "X-Stainless-OS",
                        "X-Stainless-Arch",
                        "X-Stainless-Runtime",
                        "X-Stainless-Runtime-Version",
                    )
                },
            )
        except anthropic.APIStatusError as error:
            raise _refuse(error.status_code, error.message) from None
        except anthropic.APIConnectionError:  # includes timeouts
            raise ProviderError(_UNREACHABLE) from None
        except anthropic.AnthropicError:
            raise ProviderError("The provider's answer makes no sense.") from None
    if response.stop_reason == "refusal":
        raise ProviderError(_DECLINED)
    if response.stop_reason == "max_tokens":
        raise ProviderError(_CUT)
    text = "".join(block.text for block in response.content if block.type == "text")
    return Answer(_checked(text), response.model)


async def _openai(address: str, key: str, body: dict[str, Any]) -> Answer:
    import httpx2

    try:
        async with httpx2.AsyncClient(
            timeout=SECONDS, follow_redirects=False, trust_env=_by_proxy(address)
        ) as client:
            response = await client.post(
                f"{address}{PATHS[Provider.OPENAI]}",
                json=body,
                headers={"Authorization": f"Bearer {key}", "User-Agent": "Gatehold"},
            )
    except httpx2.HTTPError:
        raise ProviderError(_UNREACHABLE) from None
    try:
        result = response.json()
        if not response.is_success:
            error = result.get("error") if isinstance(result, dict) else None
            raise _refuse(response.status_code, (error or {}).get("message", ""))
        if result["status"] == "incomplete":
            reason = (result.get("incomplete_details") or {}).get("reason")
            raise ProviderError(_CUT if reason == "max_output_tokens" else _DECLINED)
        if result["status"] != "completed":
            raise ProviderError("The provider could not finish the answer.")
        parts = [
            part
            for item in result["output"]
            if item["type"] == "message"
            for part in item["content"]
        ]
        if any(part["type"] == "refusal" for part in parts):
            raise ProviderError(_DECLINED)
        text = "".join(part["text"] for part in parts if part["type"] == "output_text")
        return Answer(_checked(text), str(result["model"]))
    except (ValueError, KeyError, TypeError, AttributeError):
        if not response.is_success:
            raise _refuse(response.status_code, "") from None
        raise ProviderError("The provider's answer makes no sense.") from None


def _checked(text: str) -> str:
    # The model only sees what is redacted, but what is kept is examined all the same.
    text = "".join(c for c in Redactor().text(text) if c.isprintable() or c == "\n").strip()
    if not text:
        raise ProviderError("The model answered nothing.")
    return text

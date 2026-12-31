from types import SimpleNamespace


class FakeLLM:
    """Minimal drop-in fake for Groq's chat.completions.create interface."""

    def __init__(self, default_response: str = "", responses=None):
        self.default_response = default_response
        self._responses = list(responses) if responses is not None else []
        self.calls = []
        self.chat = SimpleNamespace(
            completions=SimpleNamespace(create=self._create)
        )

    def set_response(self, content: str):
        self.default_response = content
        self._responses.clear()

    def queue(self, *responses: str):
        self._responses.extend(responses)

    def _create(self, **kwargs):
        self.calls.append(kwargs)
        content = (
            self._responses.pop(0)
            if self._responses
            else self.default_response
        )
        return SimpleNamespace(
            choices=[
                SimpleNamespace(message=SimpleNamespace(content=content))
            ]
        )

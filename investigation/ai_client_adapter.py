
from agents.specialist_agents import get_client


DEFAULT_MODEL = "gpt-5.6"


def create_ai_client(model=DEFAULT_MODEL):

    if not isinstance(model, str):
        raise TypeError(
            "Model must be a string."
        )

    if not model.strip():
        raise ValueError(
            "Model cannot be empty."
        )

    client = get_client()

    def request_analysis(
        system_prompt,
        user_prompt
    ):

        if not isinstance(system_prompt, str):
            raise TypeError(
                "System prompt must be a string."
            )

        if not isinstance(user_prompt, str):
            raise TypeError(
                "User prompt must be a string."
            )

        response = client.responses.create(
            model=model,
            instructions=system_prompt,
            input=user_prompt,
            store=False
        )

        text = response.output_text

        if not isinstance(text, str):
            raise TypeError(
                "AI output must be a string."
            )

        if not text.strip():
            raise ValueError(
                "AI returned empty output."
            )

        return text

    return request_analysis

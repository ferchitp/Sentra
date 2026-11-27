import os

from openai import APIConnectionError, APIStatusError, OpenAI


MODEL = "gpt-5.4-mini-2026-03-17"


def main() -> int:
    if not os.getenv("OPENAI_API_KEY", "").strip():
        print("OPENAI_API_KEY is missing from this terminal.")
        return 1

    try:
        with OpenAI(
            base_url="https://api.openai.com/v1", max_retries=0, timeout=30.0
        ) as client:
            response = client.responses.create(
                model=MODEL,
                input="Reply with exactly: OK",
                reasoning={"effort": "none"},
                max_output_tokens=16,
                store=False,
            )
    except APIConnectionError:
        print("Could not connect to OpenAI or the request timed out.")
        return 1
    except APIStatusError as exc:
        print(f"OpenAI rejected the request (HTTP {exc.status_code}).")
        return 1

    if response.status != "completed" or response.output_text.strip() != "OK":
        print(f"The request returned without the expected OK (status: {response.status}).")
        return 1

    print(f"API connection verified: OK ({response.model})")
    if response.usage is not None:
        print(f"Tokens: {response.usage.input_tokens} input, {response.usage.output_tokens} output")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

import requests
import json
import datetime
import time
import os
from pathlib import Path

# ---- read credentials from ~/Omega/.env ----
def load_env(path=Path.home() / "Omega" / ".env"):
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip("'\""))

load_env()

BASE_URL = os.environ["LLM_URL"].rstrip("/")
OLLAMA_USERNAME = os.environ["LLM_USER"]
OLLAMA_PASSWORD = os.environ["LLM_PASS"]

# Endpoints and model
QUERY_ENDPOINT = f"{BASE_URL}/api/generate"
CHAT_ENDPOINT = f"{BASE_URL}/api/chat"
MODEL_NAME = "qwen3.5:9b"
# MODEL_NAME = "qwen2.5-coder:1.5b"
# MODEL_NAME = "qwen2.5-coder:7b"
# MODEL_NAME = "qwen2.5:1.5b"
# MODEL_NAME = "qwen2.5:7b"
# MODEL_NAME = "devstral-32k:latest"
# MODEL_NAME = "gemma4:31b_custom"

NUM_CTX = 16384

def check_ollama_status():
    ps_endpoint = CHAT_ENDPOINT.rsplit("/api/", 1)[0] + "/api/ps"

    print(OLLAMA_USERNAME)
    response = requests.get(
        ps_endpoint,
        auth=requests.auth.HTTPBasicAuth(
            OLLAMA_USERNAME,
            OLLAMA_PASSWORD,
        ),
        timeout=30,
    )
    response.raise_for_status()

    data = response.json()
    models = data.get("models", [])

    print(f"\n!! loaded models: {len(models)}")

    for model in models:
        print(
            f"- {model.get('name')} | "
            f"VRAM: {model.get('size_vram', 0) / (1024 ** 3):.2f} GiB | "
            f"context: {model.get('context_length')} | "
            f"expires: {model.get('expires_at')}"
        )

    return data


def chat_llm(user_query):
    # Initial message history
    messages = [
        {
            "role": "system",
            "content": """You are a helpful assistant (...)"""
        },
        {
            "role": "user",
            "content": user_query
        }
    ]

    payload = {
        "model": MODEL_NAME,
        "messages": messages,
        "stream": False,
        "truncate": False,
        "options": {
            "temperature": 0.2,
            "num_ctx": NUM_CTX,
        }
    }

    print(f'\n!! request: {payload}')
    response = requests.post(
        CHAT_ENDPOINT,
        json=payload,
        auth=requests.auth.HTTPBasicAuth(OLLAMA_USERNAME, OLLAMA_PASSWORD),
        timeout=300,
    )
    response.raise_for_status()

    # Print response
    response = response.json()
    print(f'\n!! response: \n----\n{response["message"]["content"]}\n----')

def query_llm(user_query):
    # Initial message history

    payload = {
        "model": MODEL_NAME,
        "prompt": user_query,
        "truncate": False,
        "stream": False,
        "options": {
            "num_ctx": NUM_CTX,
        },
    }
    print(f'\n!! request: {payload}')

    headers = {"Content-Type": "application/json"}
    try:
        response = requests.post(
            QUERY_ENDPOINT,
            json=payload,
            headers=headers,
            auth=requests.auth.HTTPBasicAuth(OLLAMA_USERNAME, OLLAMA_PASSWORD),
            timeout=300,
        )
        response.raise_for_status()
        
        # Print response
        response = response.json()
        print(f'\n!! response: \n----\n{response["response"]}\n----')

    except requests.exceptions.HTTPError as e:
        print("Status code:", e.response.status_code)
        print("Response body:", e.response.text)
        # or, if it's JSON:
        try:
            print("JSON error:", e.response.json())
        except ValueError:
            pass
        raise

def make_large_payload(target_chars=300_000):
    """
    Create a large repetitive prompt.

    Rough estimate:
    - 1 token is often around 3-5 chars for English/code-like text.
    - 300,000 chars is usually far larger than an 8k/32k context window.
    """
    block = (
        "def example_function(x):\n"
        "    total = 0\n"
        "    for i in range(x):\n"
        "        total += i * 2\n"
        "    return total\n\n"
    )

    repeated = []
    current_size = 0

    while current_size < target_chars:
        repeated.append(block)
        current_size += len(block)

    return (
        "Please analyze the following Python code. "
        "This prompt is intentionally very large to test context limits.\n\n"
        + "".join(repeated)
    )


def test_payload_larger_than_context(target_chars=300_000):
    """
    Tests whether Ollama returns an error when the payload exceeds the model context.

    Important:
    - `truncate: false` is officially meaningful for embeddings.
    - For /api/chat and /api/generate, Ollama may ignore it and truncate anyway.
    - This test detects the actual behavior of your server/model.
    """

    large_prompt = make_large_payload(target_chars=target_chars)

    print(f"\n!! large payload chars: {len(large_prompt):,}")

    tests = [
        {
            "name": "chat",
            "endpoint": CHAT_ENDPOINT,
            "payload": {
                "model": MODEL_NAME,
                "messages": [
                    {
                        "role": "system",
                        "content": "You are a helpful assistant."
                    },
                    {
                        "role": "user",
                        "content": large_prompt
                    }
                ],
                "stream": False,
                "truncate": False,
                "options": {
                    "temperature": 0.2,
                    "num_ctx": NUM_CTX,
                }
            }
        },
        {
            "name": "generate",
            "endpoint": QUERY_ENDPOINT,
            "payload": {
                "model": MODEL_NAME,
                "prompt": large_prompt,
                "stream": False,
                "truncate": False,
                "options": {
                    "temperature": 0.2,
                    "num_ctx": NUM_CTX,
                }
            }
        }
    ]

    for test in tests:
        print(f"\n!! testing /api/{test['name']} with oversized payload")

        try:
            response = requests.post(
                test["endpoint"],
                json=test["payload"],
                auth=requests.auth.HTTPBasicAuth(
                    OLLAMA_USERNAME,
                    OLLAMA_PASSWORD,
                ),
                timeout=300,
            )

            print(f"Status code: {response.status_code}")

            if response.status_code >= 400:
                print("Result: ERROR returned")
                print("Response body:")
                print(response.text[:2_000])
                continue

            data = response.json()

            print("Result: request accepted")

            # Useful diagnostic fields returned by Ollama.
            prompt_eval_count = data.get("prompt_eval_count")
            eval_count = data.get("eval_count")

            if prompt_eval_count is not None:
                print(f"prompt_eval_count: {prompt_eval_count}")

            if eval_count is not None:
                print(f"eval_count: {eval_count}")

            if test["name"] == "chat":
                content = data.get("message", {}).get("content", "")
            else:
                content = data.get("response", "")

            print("Response preview:")
            print("----")
            print(content[:1_000])
            print("----")

            print(
                "Interpretation: Ollama accepted the oversized request. "
                "If the prompt exceeded context, it was probably truncated or internally limited."
            )

        except requests.exceptions.HTTPError as e:
            print("Result: HTTPError")
            print("Status code:", e.response.status_code)
            print("Response body:", e.response.text[:2_000])

        except requests.exceptions.RequestException as e:
            print("Result: RequestException")
            print(str(e))

        except ValueError:
            print("Result: response was not valid JSON")
            print(response.text[:2_000])

check_ollama_status()
test_payload_larger_than_context()

while True:
    user_input = input(">>> Prompt (type 'q' to quit): ")
    if user_input == 'q':
        print("Exiting...")
        break

    start = datetime.datetime.now()
    chat_llm(user_input)
    end = datetime.datetime.now()
    print(f">> {end} response took {round((end-start).total_seconds(),1)}s ")

    start = datetime.datetime.now()
    query_llm(user_input)
    end = datetime.datetime.now()
    print(f">> {end} response took {round((end-start).total_seconds(),1)}s ")


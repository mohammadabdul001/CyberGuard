
import requests

url = "http://127.0.0.1:11434/api/chat"

payload = {
    "model": "llama3",
    "messages": [
        {
            "role": "user",
            "content": "Hello CyberGuard, are you working?"
        }
    ],
    "stream": False
}

try:
    response = requests.post(url, json=payload, timeout=180)

    print("HTTP Status:", response.status_code)
    response.raise_for_status()

    data = response.json()
    print("Ollama response:")
    print(data["message"]["content"])

except Exception as error:
    print("Ollama test failed:", str(error))

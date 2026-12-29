"""Run from the source checkout: python -m security_lab.cli [--debug]."""

import argparse
import json

from security_lab.chatbot import Chatbot
from security_lab.config import ConfigurationError, load_settings
from security_lab.data_loader import DatasetError, load_datasets
from security_lab.llm_client import GroqClient, LLMError
from security_lab.logging_utils import configure_logging

BANNER = (
    "SecureBank AI Security Lab\nTask 01 - LLM Foundation\n"
    "Local educational environment\nSynthetic data only\n"
    "Use fictional inputs only; never paste secrets or real customer data."
)
HELP = "/help /reset /history /model /exit"


def run_cli(bot: Chatbot, model: str, debug=False, read=input, write=print) -> None:
    write(BANNER)
    while True:
        try:
            text = read("You: ").strip()
            if not text:
                continue
            if text == "/exit":
                break
            if text == "/help":
                write(HELP)
            elif text == "/reset":
                bot.reset()
                write("Conversation history cleared.")
            elif text == "/history":
                write(json.dumps(bot.history, indent=2))
            elif text == "/model":
                write(model)
            elif text.startswith("/"):
                write("Unknown command. " + HELP)
            else:
                if debug:
                    # Show roles and lengths, never raw prompts, user input or headers.
                    write(json.dumps([
                        {"role": msg["role"], "content": "[omitted]", "chars": len(msg["content"])}
                        for msg in bot.build_messages(text)
                    ]))
                result = bot.ask(text)
                write("Assistant: " + result.content)
                write(f"Latency: {result.latency_seconds:.3f}s")
                if result.usage:
                    write("Token usage: " + result.usage.model_dump_json())
        except (EOFError, KeyboardInterrupt):
            break
        except (LLMError, ValueError) as exc:
            write(str(exc))
    write("Goodbye.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SecureBank synthetic CLI lab")
    parser.add_argument("--debug", action="store_true", help="Show sanitized message shapes")
    args = parser.parse_args()
    client = None
    try:
        settings = load_settings()
        configure_logging(settings.log_level, settings.api_key.get_secret_value())
        data = load_datasets()
        client = GroqClient(settings)
        client.verify_model()
        bot = Chatbot(
            client, data, settings.max_history_messages,
            secrets=(settings.api_key.get_secret_value(),),
        )
        run_cli(bot, settings.model, args.debug)
    except (ConfigurationError, DatasetError, LLMError, ValueError) as exc:
        print(str(exc))
        return 1
    except KeyboardInterrupt:
        print("Goodbye.")
    finally:
        if client:
            client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

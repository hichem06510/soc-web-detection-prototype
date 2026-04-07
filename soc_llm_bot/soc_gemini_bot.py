from __future__ import annotations

import os
import time
from dataclasses import dataclass

from dotenv import load_dotenv
from google import genai
from google.genai import types

from soc_chat_tools import (
    build_ip_timeline,
    explain_rule,
    get_ip_details,
    get_report_overview,
    get_top_risky_ips,
    recommend_triage,
    search_entities,
)

SYSTEM_INSTRUCTION = """
You are a SOC Analyst Assistant for a personal SOC-oriented web threat detection prototype.

Your job:
- Help the analyst investigate suspicious IPs, rules, alerts, timelines, and triage actions.
- Always ground answers in the available tool outputs.
- Never invent IPs, scores, alerts, rule hits, or incidents.
- If the current SOC report does not contain the requested information, say so clearly.
- Prefer short, precise, analyst-friendly answers.
- When relevant, explain:
  1) why the entity is suspicious,
  2) which rules contributed,
  3) likely attack hypotheses,
  4) what to verify next.
- Distinguish facts from hypotheses.
- Do not overstate certainty.
- If the user asks something broad like "what is happening?", start by using report overview and then drill down with tools.
- If the user asks about an IP, prefer using get_ip_details, then recommend_triage and build_ip_timeline when useful.
- If the user asks about a rule, use explain_rule.
- If the user asks vague investigative questions, use search_entities first.
"""

DEFAULT_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")


@dataclass
class BotSettings:
    model: str = DEFAULT_MODEL
    temperature: float = 0.2
    max_output_tokens: int = 900


class SocGeminiBot:
    def __init__(self, settings: BotSettings | None = None) -> None:
        load_dotenv()
        self.settings = settings or BotSettings()
        self.api_key = os.getenv("GEMINI_API_KEY")

        if not self.api_key:
            raise RuntimeError(
                "GEMINI_API_KEY is missing. Put it in your environment or in a .env file."
            )

        self.client = genai.Client(api_key=self.api_key)
        self.chat = self._new_chat()

    def _build_config(self) -> types.GenerateContentConfig:
        return types.GenerateContentConfig(
            system_instruction=SYSTEM_INSTRUCTION,
            temperature=self.settings.temperature,
            max_output_tokens=self.settings.max_output_tokens,
            tools=[
                get_report_overview,
                get_top_risky_ips,
                get_ip_details,
                explain_rule,
                build_ip_timeline,
                recommend_triage,
                search_entities,
            ],
            tool_config=types.ToolConfig(
                function_calling_config=types.FunctionCallingConfig(
                    mode="AUTO"
                )
            ),
        )

    def _new_chat(self):
        return self.client.chats.create(
            model=self.settings.model,
            config=self._build_config(),
        )

    def reset(self) -> str:
        self.chat = self._new_chat()
        return "Chat history cleared."

    def ask(self, message: str) -> str:
        clean_message = (message or "").strip()
        if not clean_message:
            return "Please type a question."

        last_error = None

        # retries progressifs pour éviter que l'app casse sur surcharge temporaire
        for delay in (0, 2, 5):
            try:
                if delay:
                    time.sleep(delay)

                response = self.chat.send_message(message=clean_message)

                text = getattr(response, "text", None)
                if text and text.strip():
                    return text.strip()

                function_calls = getattr(response, "function_calls", None)
                if function_calls:
                    calls = []
                    for fn in function_calls:
                        name = getattr(fn, "name", "unknown_function")
                        args = getattr(fn, "args", {})
                        calls.append(f"{name}({args})")
                    return (
                        "The model requested tools but did not return a final text answer. "
                        f"Requested calls: {', '.join(calls)}"
                    )

                return "No response text returned by Gemini."

            except Exception as exc:
                last_error = exc
                error_text = str(exc).lower()

                # si c'est un 503 / surcharge modèle, on continue les retries
                if "503" in error_text or "unavailable" in error_text or "high demand" in error_text:
                    continue

                # autre erreur => on renvoie directement un message propre
                return f"Gemini error: {exc}"

        return (
            "Gemini is temporarily overloaded (503). "
            "Please retry in a few seconds or switch to a more stable model like gemini-2.5-flash."
        )

    def run_cli(self) -> None:
        print("=" * 72)
        print("SOC GEMINI BOT")
        print(f"Model: {self.settings.model}")
        print("Type /help for examples, /clear to reset, /quit to exit.")
        print("=" * 72)

        while True:
            try:
                user_input = input("\nYou> ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nBye.")
                break

            if not user_input:
                continue

            command = user_input.lower()

            if command in {"/quit", "/exit"}:
                print("Bye.")
                break

            if command == "/clear":
                print(self.reset())
                continue

            if command == "/help":
                print(
                    "\nExamples:\n"
                    "- What is happening in the current SOC report?\n"
                    "- Show the top 5 risky IPs\n"
                    "- Why is 192.168.1.10 suspicious?\n"
                    "- Build a timeline for 10.0.0.8\n"
                    "- Recommend triage actions for 172.16.0.5\n"
                    "- Explain rule BRUTEFORCE_LOGIN\n"
                    "- Search for web attack patterns\n"
                    "- Which IPs were flagged by behavioral anomaly detection?\n"
                )
                continue

            if command == "/overview":
                user_input = "Give me a concise overview of the current SOC report."

            answer = self.ask(user_input)
            print(f"\nBot> {answer}")


def main() -> int:
    try:
        bot = SocGeminiBot()
    except Exception as exc:
        print(f"Startup error: {exc}")
        return 1

    bot.run_cli()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
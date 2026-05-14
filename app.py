import json
import os
import re
from io import BytesIO

import requests
from flask import Flask, jsonify, render_template, request

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

try:
    from PIL import Image, UnidentifiedImageError
except ImportError:
    Image = None
    UnidentifiedImageError = OSError

try:
    import pytesseract
except ImportError:
    pytesseract = None


if load_dotenv:
    load_dotenv()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
OPENROUTER_MODEL = os.getenv("OPENROUTER_MODEL", "openai/gpt-3.5-turbo")

ALLOWED_IMAGE_TYPES = {
    "image/png",
    "image/jpeg",
    "image/jpg",
    "image/webp",
    "image/bmp"
}

ALLOWED_SCAM_TYPES = [
    "Banking Phishing",
    "OTP Fraud",
    "Fake Job Scam",
    "Delivery Scam",
    "Romance Scam",
    "Crypto Scam",
    "Tech Support Scam",
    "Lottery Scam",
    "Social Media Verification Scam",
    "Charity Scam",
    "Unknown / General Suspicious Activity",
]


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    message = (request.form.get("message") or "").strip()
    image = request.files.get("image")
    ocr_text = ""

    if image and image.filename:
        if image.mimetype not in ALLOWED_IMAGE_TYPES:
            return jsonify({
                "error": "Unsupported image type. Upload PNG, JPG, WEBP, or BMP."
            }), 400

        ocr_text = extract_text_from_image(image)

    combined_message = "\n\n".join(
        part for part in [message, ocr_text] if part
    ).strip()

    if not combined_message:
        return jsonify({
            "error": "Please provide message text or screenshot."
        }), 400

    if len(combined_message) > 5000:
        return jsonify({
            "error": "Message too long. Keep under 5000 characters."
        }), 400

    api_key = os.getenv("OPENROUTER_API_KEY")

    if not api_key:
        return jsonify({
            "error": "Server configuration error."
        }), 500

    behavior_risk = calculate_behavior_risk(combined_message)

    try:
        ai_result = call_openrouter(api_key, combined_message)
        result = normalize_result(ai_result, combined_message, behavior_risk)
        return jsonify(result)

    except requests.RequestException:
        return jsonify({
            "error": "AI service unavailable. Try again later."
        }), 502

    except (KeyError, ValueError, json.JSONDecodeError):
        return jsonify({
            "error": "Invalid AI response."
        }), 502


def extract_text_from_image(file_storage):
    if pytesseract is None or Image is None:
        return ""

    try:
        image_bytes = file_storage.read()
        file_storage.stream.seek(0)

        image = Image.open(BytesIO(image_bytes))
        extracted = pytesseract.image_to_string(image)

        return extracted.strip()

    except (UnidentifiedImageError, OSError, RuntimeError):
        return ""


def call_openrouter(api_key, message):
    prompt = build_prompt(message)

    response = requests.post(
        OPENROUTER_URL,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": os.getenv(
                "OPENROUTER_SITE_URL",
                "https://lielens.onrender.com"
            ),
            "X-Title": "LieLens",
        },
        json={
            "model": OPENROUTER_MODEL,
            "temperature": 0.4,
            "messages": [
                {
                    "role": "user",
                    "content": prompt
                }
            ],
        },
        timeout=30,
    )

    response.raise_for_status()

    data = response.json()
    ai_text = data["choices"][0]["message"]["content"]

    cleaned = ai_text.replace("```json", "").replace("```", "").strip()

    return json.loads(cleaned)


def build_prompt(message):
    return f"""
You are an advanced cybersecurity scam detection AI.

Analyze the suspicious message carefully.

IMPORTANT:
- Actually analyze content
- Dynamic scam probability
- Dynamic scam type
- Return ONLY valid JSON
- No markdown
- No extra explanation

JSON format:

{{
  "riskLevel": "LOW or MEDIUM or HIGH",
  "scamProbability": 0-100,
  "scamType": "dynamic classification",
  "behaviorSignals": ["patterns detected"],
  "redFlags": ["warning signs"],
  "explanation": "analysis explanation",
  "advice": ["3 practical recommendations"]
}}

Message:
{message}
"""


def calculate_behavior_risk(message):
    rules = [
        (
            "Urgency or deadline pressure",
            16,
            re.compile(
                r"\b(urgent|immediately|act now|deadline|expires?)\b",
                re.I
            ),
        ),
        (
            "Threats or fear-based wording",
            18,
            re.compile(
                r"\b(blocked|suspended|locked|legal action|arrest)\b",
                re.I
            ),
        ),
        (
            "Sensitive info requests",
            24,
            re.compile(
                r"\b(password|otp|pin|cvv|bank details|login)\b",
                re.I
            ),
        ),
        (
            "Money or prize bait",
            18,
            re.compile(
                r"\b(pay|transfer|refund|prize|lottery|winner|crypto)\b",
                re.I
            ),
        ),
        (
            "Suspicious links",
            18,
            re.compile(
                r"(https?://|www\.|bit\.ly|tinyurl)",
                re.I
            ),
        ),
    ]

    score = 0
    signals = []

    for label, weight, pattern in rules:
        if pattern.search(message):
            score += weight
            signals.append(label)

    return {
        "percentage": min(100, round(score)),
        "signals": signals
    }


def normalize_risk_percentage(ai_percentage, behavior_percentage):
    try:
        safe_ai = max(0, min(100, float(ai_percentage)))
    except (TypeError, ValueError):
        safe_ai = behavior_percentage

    return round((safe_ai * 0.65) + (behavior_percentage * 0.35))


def normalize_scam_type(ai_scam_type, message):
    clean_type = ai_scam_type.strip() if isinstance(ai_scam_type, str) else ""

    for scam_type in ALLOWED_SCAM_TYPES:
        if scam_type.lower() == clean_type.lower():
            return scam_type

    return "Unknown / General Suspicious Activity"


def merge_unique_lists(*lists):
    values = []

    for value_list in lists:
        if isinstance(value_list, list):
            values.extend(
                item.strip()
                for item in value_list
                if isinstance(item, str) and item.strip()
            )

    return list(dict.fromkeys(values))


def normalize_advice(advice):
    fallback = [
        "Do not share passwords or OTPs.",
        "Verify sender through official sources.",
        "Avoid clicking suspicious links.",
    ]

    if not isinstance(advice, list):
        return fallback

    cleaned = [
        item.strip()
        for item in advice
        if isinstance(item, str) and item.strip()
    ]

    return cleaned[:5] or fallback


def normalize_result(ai_result, message, behavior_risk):
    ai_probability = ai_result.get(
        "scamProbability",
        behavior_risk["percentage"]
    )

    scam_probability = normalize_risk_percentage(
        ai_probability,
        behavior_risk["percentage"]
    )

    if scam_probability <= 30:
        risk_level = "LOW"
    elif scam_probability <= 70:
        risk_level = "MEDIUM"
    else:
        risk_level = "HIGH"

    return {
        "riskLevel": risk_level,
        "scamProbability": scam_probability,
        "scamType": normalize_scam_type(
            ai_result.get("scamType"),
            message
        ),
        "behaviorSignals": merge_unique_lists(
            ai_result.get("behaviorSignals"),
            behavior_risk["signals"]
        ),
        "redFlags": merge_unique_lists(
            ai_result.get("redFlags"),
            behavior_risk["signals"]
        ),
        "explanation": ai_result.get(
            "explanation",
            "Message analyzed for scam indicators."
        ),
        "advice": normalize_advice(ai_result.get("advice")),
    }


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
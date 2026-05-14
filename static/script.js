const analysisForm = document.getElementById("analysisForm");
const messageInput = document.getElementById("messageInput");
const charCount = document.getElementById("charCount");
const imageUpload = document.getElementById("imageUpload");
const imagePreview = document.getElementById("imagePreview");
const uploadArea = document.getElementById("uploadArea");
const ocrLoading = document.getElementById("ocrLoading");
const ocrStatus = document.getElementById("ocrStatus");
let selectedImageFile = null;

const loadingSection = document.getElementById("loadingSection");
const resultsSection = document.getElementById("resultsSection");
const emptyState = document.getElementById("emptyState");
const resetBtn = document.getElementById("resetBtn");

const riskBadge = document.getElementById("riskBadge");
const riskBar = document.getElementById("riskBar");
const riskDescription = document.getElementById("riskDescription");

const scamPercentage = document.getElementById("scamPercentage");
const probabilityScale = document.getElementById("probabilityScale");
const scamType = document.getElementById("scamType");

const flagCount = document.getElementById("flagCount");
const redFlagsList = document.getElementById("redFlagsList");

const explanationText = document.getElementById("explanationText");
const adviceList = document.getElementById("adviceList");

messageInput.addEventListener("input", () => {
    updateCharacterCount();
});

imageUpload.addEventListener("change", () => {
    const [file] = imageUpload.files;

    if (file) {
        selectedImageFile = file;
        handleImageUpload(file);
    }
});

["dragenter", "dragover"].forEach(eventName => {
    uploadArea.addEventListener(eventName, (event) => {
        event.preventDefault();
        uploadArea.classList.add("drag-over");
    });
});

["dragleave", "drop"].forEach(eventName => {
    uploadArea.addEventListener(eventName, (event) => {
        event.preventDefault();
        uploadArea.classList.remove("drag-over");
    });
});

uploadArea.addEventListener("drop", (event) => {
    const [file] = event.dataTransfer.files;

    if (file) {
        selectedImageFile = file;
        handleImageUpload(file);
    }
});

analysisForm.addEventListener("submit", async (e) => {
    e.preventDefault();

    const userMessage = messageInput.value.trim();
    const imageFile = selectedImageFile || imageUpload.files[0];

    if (!userMessage && !imageFile) {
        alert("Please paste a suspicious message or upload a screenshot first.");
        return;
    }

    emptyState.hidden = true;
    resultsSection.hidden = true;
    loadingSection.hidden = false;

    try {
        const result = await analyzeMessage(userMessage, imageFile);
        updateUI(result);
    } catch (error) {
        console.error("Analysis Error:", error);
        alert("Analysis failed: " + error.message);
    } finally {
        loadingSection.hidden = true;
    }
});

resetBtn.addEventListener("click", () => {
    messageInput.value = "";
    imageUpload.value = "";
    selectedImageFile = null;
    imagePreview.innerHTML = "";
    imagePreview.hidden = true;
    ocrLoading.hidden = true;
    updateCharacterCount();

    resultsSection.hidden = true;
    emptyState.hidden = false;
});

async function handleImageUpload(file) {
    if (!file.type.startsWith("image/")) {
        alert("Please upload a valid screenshot image.");
        imageUpload.value = "";
        return;
    }

    showImagePreview(file);

    if (!window.Tesseract) {
        alert("OCR library could not be loaded. Please check your internet connection and try again.");
        return;
    }

    ocrLoading.hidden = false;
    ocrStatus.textContent = "Preparing screenshot for OCR...";

    try {
        const { data } = await Tesseract.recognize(file, "eng", {
            logger: updateOcrProgress
        });
        const extractedText = data.text.trim();

        if (!extractedText) {
            alert("No readable text was found in this screenshot. Try a clearer image.");
            return;
        }

        messageInput.value = extractedText;
        updateCharacterCount();
        ocrStatus.textContent = "Text extracted successfully.";
    } catch (error) {
        console.error("OCR Error:", error);
        alert("OCR failed. Please try another screenshot or paste the text manually.");
    } finally {
        setTimeout(() => {
            ocrLoading.hidden = true;
        }, 700);
    }
}

function showImagePreview(file) {
    const imageUrl = URL.createObjectURL(file);
    const image = document.createElement("img");

    image.src = imageUrl;
    image.alt = "Uploaded screenshot preview";
    image.onload = () => URL.revokeObjectURL(imageUrl);

    imagePreview.innerHTML = "";
    imagePreview.appendChild(image);
    imagePreview.hidden = false;
}

function updateOcrProgress(message) {
    if (message.status === "recognizing text" && Number.isFinite(message.progress)) {
        const progress = Math.round(message.progress * 100);
        ocrStatus.textContent = `Extracting text from screenshot... ${progress}%`;
        return;
    }

    if (message.status) {
        ocrStatus.textContent = `${formatOcrStatus(message.status)}...`;
    }
}

function formatOcrStatus(status) {
    return status
        .replace(/-/g, " ")
        .replace(/\b\w/g, letter => letter.toUpperCase());
}

function updateCharacterCount() {
    charCount.textContent = `${messageInput.value.length} / 5000`;
}

async function analyzeMessage(userMessage, imageFile) {
    const formData = new FormData();
    formData.append("message", userMessage);

    if (imageFile) {
        formData.append("image", imageFile);
    }

    const response = await fetch("/analyze", {
        method: "POST",
        body: formData
    });

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
        throw new Error(data.error || `Analysis failed with status ${response.status}`);
    }

    return data;
}

function updateUI(result) {
    resultsSection.hidden = false;

    riskBadge.textContent = `${result.riskLevel} RISK`;
    scamPercentage.textContent = `${result.scamProbability}%`;
    scamType.textContent = result.scamType || "Unknown / General Suspicious Activity";

    riskBar.style.width = `${result.scamProbability}%`;
    probabilityScale.style.width = `${result.scamProbability}%`;

    riskDescription.textContent =
        `AI estimates this message has a ${result.scamProbability}% scam probability.`;

    redFlagsList.innerHTML = "";

    const redFlags = Array.isArray(result.redFlags) && result.redFlags.length
        ? result.redFlags
        : ["No strong scam behavior detected."];

    redFlags.forEach(flag => {
        const li = document.createElement("li");
        li.textContent = flag;
        redFlagsList.appendChild(li);
    });

    flagCount.textContent = redFlags.length;

    explanationText.textContent = result.explanation;

    adviceList.innerHTML = "";

    const adviceItems = Array.isArray(result.advice) && result.advice.length
        ? result.advice
        : [
            "Do not share passwords, OTPs, or payment details through messages.",
            "Verify the sender using an official phone number, website, or app.",
            "Avoid clicking links until you are sure the message is legitimate."
        ];

    adviceItems.forEach(advice => {
        const li = document.createElement("li");
        li.textContent = advice;
        adviceList.appendChild(li);
    });
}

function calculateBehaviorRisk(message) {
    const text = message.toLowerCase();
    const rules = [
        {
            label: "Urgency or deadline pressure",
            weight: 16,
            pattern: /\b(urgent|immediately|right now|act now|limited time|expires?|deadline|within \d+\s?(hours?|minutes?|days?))\b/i
        },
        {
            label: "Threats or fear-based wording",
            weight: 18,
            pattern: /\b(blocked|suspended|locked|legal action|penalty|fine|arrest|account closure|deactivated|terminated)\b/i
        },
        {
            label: "Requests for passwords, OTPs, or sensitive details",
            weight: 24,
            pattern: /\b(password|otp|one[-\s]?time password|pin|cvv|card number|bank details|login|verify your account|kyc)\b/i
        },
        {
            label: "Money, prize, refund, or payment pressure",
            weight: 18,
            pattern: /\b(pay|payment|transfer|refund|prize|reward|lottery|winner|cashback|investment|crypto|processing fee)\b/i
        },
        {
            label: "Suspicious link or shortened URL",
            weight: 18,
            pattern: /(https?:\/\/|www\.|bit\.ly|tinyurl|t\.co|goo\.gl|shorturl|rebrand\.ly)/i
        },
        {
            label: "Impersonation of an official service or authority",
            weight: 14,
            pattern: /\b(bank|police|government|income tax|courier|delivery|support team|customer care|whatsapp|facebook|instagram|amazon|paypal|upi)\b/i
        },
        {
            label: "Secrecy or pressure not to verify",
            weight: 16,
            pattern: /\b(confidential|do not tell|secret|keep this private|do not share this message|only for you)\b/i
        },
        {
            label: "Unusual grammar, spelling, or excessive punctuation",
            weight: 10,
            test: value => /[!?]{2,}/.test(value) || /\b(congratulation|kindly|dear customer|sir\/madam|benifit|varify|recieve)\b/i.test(value)
        }
    ];

    let score = 0;
    const signals = [];

    rules.forEach(rule => {
        const matched = rule.pattern
            ? rule.pattern.test(message)
            : rule.test(message);

        if (matched) {
            score += rule.weight;
            signals.push(rule.label);
        }
    });

    const upperCaseWords = message.match(/\b[A-Z]{3,}\b/g) || [];
    if (upperCaseWords.length >= 3) {
        score += 8;
        signals.push("Heavy use of all-caps emphasis");
    }

    if (text.length < 35 && signals.length >= 2) {
        score += 8;
        signals.push("Short message with multiple pressure signals");
    }

    return {
        percentage: Math.min(100, Math.round(score)),
        signals
    };
}

function normalizeRiskPercentage(aiPercentage, behaviorPercentage) {
    const numericAiPercentage = Number(aiPercentage);
    const safeAiPercentage = Number.isFinite(numericAiPercentage)
        ? Math.max(0, Math.min(100, numericAiPercentage))
        : behaviorPercentage;

    return Math.round((safeAiPercentage * 0.65) + (behaviorPercentage * 0.35));
}

function normalizeScamType(aiScamType, message) {
    const allowedTypes = [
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
        "Unknown / General Suspicious Activity"
    ];
    const cleanAiScamType = typeof aiScamType === "string" ? aiScamType.trim() : "";
    const exactMatch = allowedTypes.find(type => type.toLowerCase() === cleanAiScamType.toLowerCase());

    if (exactMatch) {
        return exactMatch;
    }

    return classifyScamTypeFromText(message);
}

function classifyScamTypeFromText(message) {
    const typeRules = [
        {
            type: "Banking Phishing",
            pattern: /\b(bank|account|debit|credit card|netbanking|upi|kyc|blocked account|verify your account)\b/i
        },
        {
            type: "OTP Fraud",
            pattern: /\b(otp|one[-\s]?time password|verification code|security code|pin)\b/i
        },
        {
            type: "Fake Job Scam",
            pattern: /\b(job|hiring|work from home|salary|interview|recruiter|registration fee|vacancy)\b/i
        },
        {
            type: "Delivery Scam",
            pattern: /\b(parcel|package|delivery|courier|shipment|tracking|customs fee|address confirmation)\b/i
        },
        {
            type: "Romance Scam",
            pattern: /\b(love|relationship|dating|sweetheart|romance|lonely|trust me|send money)\b/i
        },
        {
            type: "Crypto Scam",
            pattern: /\b(crypto|bitcoin|ethereum|wallet|trading|investment|double your money|forex)\b/i
        },
        {
            type: "Tech Support Scam",
            pattern: /\b(virus|malware|computer infected|tech support|remote access|anydesk|teamviewer|support agent)\b/i
        },
        {
            type: "Lottery Scam",
            pattern: /\b(lottery|winner|prize|jackpot|claim reward|cash prize|selected)\b/i
        },
        {
            type: "Social Media Verification Scam",
            pattern: /\b(instagram|facebook|whatsapp|telegram|social media|blue tick|verified badge|verification link)\b/i
        },
        {
            type: "Charity Scam",
            pattern: /\b(charity|donation|relief fund|fundraiser|medical help|disaster relief|ngo)\b/i
        }
    ];

    const match = typeRules.find(rule => rule.pattern.test(message));

    return match ? match.type : "Unknown / General Suspicious Activity";
}

function mergeUniqueLists(...lists) {
    const values = lists
        .filter(Array.isArray)
        .flat()
        .filter(item => typeof item === "string" && item.trim());

    return [...new Set(values.map(item => item.trim()))];
}

function appendBehaviorSummary(explanation, behaviorPercentage, signals) {
    const baseExplanation = typeof explanation === "string" && explanation.trim()
        ? explanation.trim()
        : "The message was analyzed for scam and manipulation patterns.";

    if (!signals.length) {
        return `${baseExplanation} Text behavior risk score: ${behaviorPercentage}%, with no strong pressure or sensitive-data patterns found.`;
    }

    return `${baseExplanation} Text behavior risk score: ${behaviorPercentage}%, based on: ${signals.join(", ")}.`;
}

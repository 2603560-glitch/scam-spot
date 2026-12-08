// SCAM SPOT - same rules as the original program

// ---------- 1. Scoring rules ----------
const RED_FLAGS = [
  { name: "Urgency / pressure", points: 15,
    tip: "Slow down. Scammers rush you so that you do not think.",
    words: ["urgent", "immediately", "act now", "last chance",
            "expires today", "within 24 hours"] },
  { name: "Too-good-to-be-true offer", points: 20,
    tip: "You cannot win a draw you never entered.",
    words: ["lottery", "you won", "you have won", "prize", "free gift",
            "cash reward", "claim your"] },
  { name: "Asks for private data", points: 25,
    tip: "Never share an OTP, PIN or password with anyone.",
    words: ["otp", "password", "pin code", "your pin", "atm pin", "cnic",
            "verify your account", "bank details"] },
  { name: "Account threat", points: 30,
    tip: "Do not panic. Check your account in the official app.",
    words: ["account is suspended", "account has been suspended", "account will be blocked", "has been blocked"] },
  { name: "Fake job / easy money", points: 30,
    tip: "Real jobs do not promise easy money or ask you to pay.",
    words: ["work from home and earn", "earn daily", "earn money online", "double your money", "guaranteed profit"] },
  { name: "Payment request", points: 30,
    tip: "Do not send money until you confirm with the real company.",
    words: ["parcel is held", "pay the fee", "processing fee", "registration fee", "send money"] },
  { name: "Roman Urdu scam phrase", points: 35,
    tip: "Call the company on its official number. Do not use the number in the message.",
    words: ["inaam nikla", "inam nikla", "lottery nikli", "otp bhejein", "otp batayein", "account band"] }
];

const LINK_TIP = "Do not click. Open the official app or type the address yourself.";
const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl"];
const RISKY_ENDINGS = [".xyz", ".top", ".click", ".info"];

// Finds http/https links, www links and bare ones like bit.ly/abc
const LINK_PATTERN = /https?:\/\/[^\s<>"']+|www\.[^\s<>"']+|(?<![@\w.-])(?:[a-z0-9-]+\.)+(?:com|net|org|pk|info|xyz|top|click|ly|co|gl)(?![\w-]|\.\w)(?:\/[^\s<>"']*)?/g;

// ---------- 2. Checking functions ----------
function findLinks(text) {
  const links = text.match(LINK_PATTERN) || [];
  return links.map(link => link.replace(/[.,!?;:)\]]+$/, ""));
}

// "http://www.abc.xyz/login" -> "abc.xyz"
function getDomain(link) {
  let domain = link.replace(/^https?:\/\//, "").split(/[\/?#]/)[0];
  domain = domain.split("@").pop();     // real site comes after any @
  domain = domain.split(":")[0];        // remove port number
  return domain.replace(/^www\./, "").replace(/\.+$/, "");
}

function checkText(text) {
  const found = [];
  for (const flag of RED_FLAGS) {
    // \b means whole words only, so "otp" does not match "hotpot"
    const matches = flag.words.filter(word => new RegExp("\\b" + word + "s?\\b").test(text));
    if (matches.length > 0) {
      found.push({ points: flag.points, tip: flag.tip,
                   reason: flag.name + " (found: " + matches.join(", ") + ")" });
    }
  }
  return found;
}

function checkLink(link) {
  const found = [];
  const domain = getDomain(link);
  const add = (points, reason) => found.push({ points, reason, tip: LINK_TIP });

  if (link.startsWith("http://")) add(10, "Link is not secure (http, not https)");
  if (SHORTENERS.includes(domain)) add(20, "Shortened link hides the real address");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(domain)) add(25, "Link uses a raw IP address");
  if (RISKY_ENDINGS.some(end => domain.endsWith(end))) add(15, "Link ends with a risky domain type");
  return found;
}

function analyze(message) {
  const text = message.toLowerCase();
  let findings = checkText(text);
  for (const link of findLinks(text)) {
    findings = findings.concat(checkLink(link));
  }

  let score = 0;
  const reasons = [];
  const tips = [];
  for (const item of findings) {
    if (reasons.includes(item.reason)) continue;   // count each warning once
    score += item.points;
    reasons.push(item.reason);
    if (!tips.includes(item.tip)) tips.push(item.tip);
  }
  return { score: Math.min(score, 100), reasons, tips };
}

function getVerdict(score) {
  if (score >= 60) return { label: "HIGH RISK", style: "high",
    advice: "Very likely a scam. Do not click or share codes. Delete and report it." };
  if (score >= 30) return { label: "SUSPICIOUS", style: "suspicious",
    advice: "Do not click or reply. Check through the official app or website." };
  return { label: "LOW RISK", style: "low", advice: "Looks okay, but stay alert." };
}

// ---------- 3. History (date, score and verdict only) ----------
let historyList = [];
try {
  historyList = JSON.parse(localStorage.getItem("scamSpotHistory")) || [];
} catch (error) { /* storage not available */ }

function saveHistory() {
  try {
    localStorage.setItem("scamSpotHistory", JSON.stringify(historyList));
  } catch (error) { /* storage not available */ }
}

// ---------- 4. Showing things on the page ----------
const byId = id => document.getElementById(id);

function fillList(id, items) {
  byId(id).innerHTML = "";
  for (const item of items) {
    const line = document.createElement("li");
    line.textContent = item;           // textContent is safe from injected code
    byId(id).appendChild(line);
  }
}

function showHistory() {
  fillList("history", historyList.length ? historyList : ["No history yet."]);
}

byId("checkButton").addEventListener("click", () => {
  const message = byId("message").value.trim();
  if (message === "") {
    alert("Please paste a message first.");
    return;
  }

  const { score, reasons, tips } = analyze(message);
  const verdict = getVerdict(score);

  byId("result").hidden = false;
  byId("result").querySelector("h2").textContent = verdict.label + " (" + score + "/100)";
  byId("verdict").className = verdict.style;
  byId("barFill").parentElement.className = "bar " + verdict.style;
  byId("barFill").style.width = score + "%";
  byId("advice").textContent = verdict.advice;
  fillList("reasons", reasons.length ? reasons
           : ["No known warning signs found. This is not a guarantee."]);
  fillList("tips", tips);
  byId("tipsArea").hidden = tips.length === 0;

  historyList.unshift(new Date().toLocaleString() + " | " + score + "/100 | " + verdict.label);
  historyList = historyList.slice(0, 10);     // keep the last 10
  saveHistory();
  showHistory();

  // Warn the user with a pop-up
  if (score >= 60) {
    setTimeout(() => alert("WARNING! This looks like a scam. Do not click, reply or send money."), 100);
  }
});

byId("clearButton").addEventListener("click", () => {
  byId("message").value = "";
  byId("result").hidden = true;
});

byId("clearHistory").addEventListener("click", () => {
  historyList = [];
  saveHistory();
  showHistory();
});

showHistory();


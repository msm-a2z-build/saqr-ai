/* Language and theme for every page. English is the default; Arabic is the option. */
/* The product name lives here and nowhere else in the UI. Change these two strings to rename it. */
const PRODUCT = { en: "Saqr AI", ar: "صقر AI" };

const STRINGS = {
  en: {
    "app.name": PRODUCT.en, "nav.dashboard": "Dashboard", "nav.models": "Models", "nav.approvals": "Approvals",
    "auth.title": "Sign in", "auth.email": "Email", "auth.password": "Password",
    "auth.submit": "Sign in", "auth.signout": "Sign out",
    "auth.hint": "Accounts are created on this machine with:",
    "runs.new": "Start a run", "runs.goal": "What should it do?", "runs.create": "Create run",
    "runs.mine": "Your runs", "runs.empty": "no runs yet", "runs.created": "created",
    "runs.creating": "creating…",
    "chat.title": "Chat", "chat.placeholder": "Ask the engine something.",
    "chat.send": "Send", "chat.stop": "Stop", "chat.model": "model",
    "chat.idle": "idle", "chat.streaming": "streaming", "chat.finished": "finished",
    "chat.stopped": "stopped", "chat.failed": "failed",
    "models.title": "Models", "models.lead": "Connect a provider, then pick the model it can reach.",
    "models.providers": "Providers", "models.choose": "Choose a provider",
    "models.key": "API key for", "models.key.placeholder": "paste the key, then save",
    "models.key.save": "Save key and fetch models", "models.key.needless": "This provider needs no key.",
    "models.model": "Model", "models.model.source": "list source",
    "models.refresh": "Refresh from provider",
    "models.chain": "Fallback order",
    "models.chain.lead": "Order matters. A run moves down this list when a model's quota is gone, it is rate limited, the key is rejected, the provider is down, or it times out. Every move is recorded in the run.",
    "models.chain.save": "Save order", "models.chain.add": "add a provider…",
    "models.secrets.missing": "Keys will be written to",
    "models.secrets.present": "Keys are stored in",
    "models.secrets.tail": "on this machine. Not in the database, not sent to us.",
    "models.nokey": "no key", "models.nokeyneeded": "no key needed",
    "models.note.bundled": "no key yet, so this is the bundled starting list",
    "models.role.work": "work", "models.role.plan": "plan", "models.role.verify": "verify",
    "theme.to": "Dark", "theme.to.light": "Light", "lang.to": "العربية",
    "run.back": "← all runs", "run.items": "What happened", "run.audit": "Audit trail",
    "run.audit.lead": "Every state change of this run is appended to a hash chain.",
    "run.chain.ok": "chain verifies", "run.chain.bad": "chain broken",
    "run.items.empty": "this run has no items yet",
    "run.kind.chat.question": "question", "run.kind.chat.answer": "answer",
    "approvals.title": "Approvals", "approvals.lead": "A run that needs permission stops here until a person answers.",
    "approvals.pending": "Waiting for you", "approvals.recent": "Recent decisions",
    "approvals.allow": "Allow", "approvals.deny": "Deny", "approvals.empty": "nothing here",
    "approvals.note_ph": "why (optional), recorded with the decision"
  },
  ar: {
    "app.name": PRODUCT.ar, "nav.dashboard": "لوحة التحكم", "nav.models": "الموديلات", "nav.approvals": "الموافقات",
    "auth.title": "تسجيل الدخول", "auth.email": "البريد", "auth.password": "كلمة السر",
    "auth.submit": "دخول", "auth.signout": "خروج",
    "auth.hint": "الحسابات بتتعمل على الجهاز بالأمر:",
    "runs.new": "ابدأ مهمة", "runs.goal": "عايزها تعمل إيه؟", "runs.create": "إنشاء",
    "runs.mine": "مهامك", "runs.empty": "مفيش مهام لسه", "runs.created": "اتعملت",
    "runs.creating": "بيتعمل…",
    "chat.title": "المحادثة", "chat.placeholder": "اسأل المحرك حاجة",
    "chat.send": "إرسال", "chat.stop": "إيقاف", "chat.model": "الموديل",
    "chat.idle": "جاهز", "chat.streaming": "بيتبعت", "chat.finished": "خلص",
    "chat.stopped": "اتوقف", "chat.failed": "فشل",
    "models.title": "الموديلات", "models.lead": "اربط مزود، وبعدها اختار الموديل اللي مفتاحك يوصله.",
    "models.providers": "المزودين", "models.choose": "اختار المزود",
    "models.key": "مفتاح", "models.key.placeholder": "الصق المفتاح هنا",
    "models.key.save": "حفظ وجيب الموديلات", "models.key.needless": "المزود ده مش محتاج مفتاح.",
    "models.model": "الموديل", "models.model.source": "مصدر القائمة",
    "models.refresh": "تحديث من المزود",
    "models.chain": "ترتيب البدائل",
    "models.chain.lead": "الترتيب مهم. المهمة بتنزل للي بعده لو الموديل خلص رصيده، أو اتعمل rate limit، أو المفتاح اترفض، أو المزود واقع، أو الوقت عدّى. كل حركة بتتسجل في المهمة.",
    "models.chain.save": "حفظ الترتيب", "models.chain.add": "ضيف مزود…",
    "models.secrets.missing": "المفاتيح هتتحفظ في",
    "models.secrets.present": "المفاتيح محفوظة في",
    "models.secrets.tail": "على الجهاز. مش في قاعدة بيانات ومش عندنا.",
    "models.nokey": "من غير مفتاح", "models.nokeyneeded": "مش محتاج مفتاح",
    "models.note.bundled": "لسه مفيش مفتاح، فالقائمة دي من الكتالوج اللي معانا",
    "models.role.work": "الشغل", "models.role.plan": "التخطيط", "models.role.verify": "التحقق",
    "theme.to": "غامق", "theme.to.light": "فاتح", "lang.to": "English",
    "run.back": "→ كل المهام", "run.items": "اللي حصل", "run.audit": "سجل التدقيق",
    "run.audit.lead": "كل تغيير في حالة المهمة بيتضاف لسلسلة هاش.",
    "run.chain.ok": "السلسلة سليمة", "run.chain.bad": "السلسلة مكسورة",
    "run.items.empty": "المهمة دي لسه مفيهاش بنود",
    "run.kind.chat.question": "سؤال", "run.kind.chat.answer": "إجابة",
    "approvals.title": "الموافقات", "approvals.lead": "المهمة اللي محتاجة إذن بتستنى هنا لحد ما حد يرد.",
    "approvals.pending": "مستنية ردك", "approvals.recent": "آخر القرارات",
    "approvals.allow": "اسمح", "approvals.deny": "ارفض", "approvals.empty": "مفيش حاجة هنا",
    "approvals.note_ph": "السبب (اختياري)، بيتسجل مع القرار"
  }
};

const ui = {
  lang() { return localStorage.getItem("nawa.lang") || "en"; },
  theme() { return localStorage.getItem("nawa.theme") || "dark"; },
  t(key) { return (STRINGS[this.lang()] || STRINGS.en)[key] || key; },
  apply() {
    const lang = this.lang();
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    document.documentElement.dataset.theme = this.theme();
    const suffix = document.documentElement.dataset.title;
    document.title = PRODUCT[lang] + (suffix ? " · " + suffix : "");
    for (const el of document.querySelectorAll("[data-i18n]")) el.textContent = this.t(el.dataset.i18n);
    for (const el of document.querySelectorAll("[data-i18n-ph]")) el.placeholder = this.t(el.dataset.i18nPh);
    const langBtn = document.getElementById("lang-toggle");
    if (langBtn) langBtn.textContent = this.t("lang.to");
    const themeBtn = document.getElementById("theme-toggle");
    if (themeBtn) themeBtn.textContent = this.t(this.theme() === "dark" ? "theme.to.light" : "theme.to");
    document.dispatchEvent(new CustomEvent("nawa:applied"));
  },
  setLang(lang) { localStorage.setItem("nawa.lang", lang); this.apply(); },
  setTheme(theme) { localStorage.setItem("nawa.theme", theme); this.apply(); },
  wire() {
    const langBtn = document.getElementById("lang-toggle");
    if (langBtn) langBtn.onclick = () => this.setLang(this.lang() === "ar" ? "en" : "ar");
    const themeBtn = document.getElementById("theme-toggle");
    if (themeBtn) themeBtn.onclick = () => this.setTheme(this.theme() === "dark" ? "light" : "dark");
    this.apply();
  }
};
window.nawaUI = ui;
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => ui.wire());
else ui.wire();

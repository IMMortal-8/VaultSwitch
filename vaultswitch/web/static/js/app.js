(() => {
  "use strict";

  const I18N = {
    ar: {
      subtitle: "مبدّل حسابات محلي مشفّر 100%",
      badgeOffline: "محلي 100% — بدون إنترنت",
      vaultLockedPill: "الخزنة مقفلة",
      vaultUnlockedPill: "الخزنة مفتوحة",
      vaultNewPill: "إعداد جديد",
      btnActivity: "سجل الجلسة",
      btnSettings: "الأمان والإعدادات",
      btnLock: "قفل الخزنة",
      setupTitle: "إنشاء الخزنة المشفّرة",
      setupDesc: "لن يتم تخزين أي حساب أو جلسة كنص مكشوف على جهازك. يتم تشفير كل شيء محلياً عبر AES-256-GCM وArgon2id.",
      masterPassword: "كلمة المرور الرئيسية (10 أحرف على الأقل)",
      confirmPassword: "تأكيد كلمة المرور",
      dpapiBindLabel: "ربط الخزنة بحساب Windows الحالي (DPAPI) — يمنع فك التشفير على جهاز آخر حتى مع معرفة كلمة المرور",
      btnCreateVault: "إنشاء وتأمين الخزنة",
      unlockTitle: "الخزنة مقفلة",
      unlockDesc: "أدخل كلمة المرور الرئيسية لفك تشفير الفهرس وحساباتك داخل الذاكرة فقط.",
      btnUnlockVault: "فتح الخزنة",
      secZeroNet: "صفر اتصالات",
      secZeroNetSub: "لا تحديثات، لا تقارير أعطال",
      secKdfSub: "Argon2id (128 MiB)",
      secZeroPlain: "صفر ملفات مكشوفة",
      secZeroPlainSub: "فك التشفير في الذاكرة فقط",
      platformsTitle: "المنصات المدعومة",
      btnCapture: "حفظ الحساب الحالي",
      btnAddNew: "إضافة حساب جديد",
      btnLaunch: "تشغيل",
      btnClose: "إغلاق",
      steamOfflineLabel: "تشغيل Steam في وضع Offline عند التبديل",
      steamAutoNote: "يقرأ VaultSwitch حسابات Steam مباشرة من loginusers.vdf ويحدّث AutoLoginUser بأمان.",
      installed: "مثبّت",
      notInstalled: "غير مثبّت",
      running: "قيد التشغيل",
      stopped: "مغلق",
      switchBtn: "تبديل للحساب",
      deleteBtn: "حذف",
      activeTag: "الحساب النشط",
      emptyGeneric: "لا توجد حسابات محفوظة لهذه المنصة. سجّل دخولك في المشغّل ثم اضغط «حفظ الحساب الحالي».",
      emptySteam: "لم يتم العثور على حسابات Steam في loginusers.vdf.",
      autoLockLabel: "القفل التلقائي بعد الخمول (دقائق):",
      pwWeak: "كلمة المرور يجب أن تكون 10 أحرف على الأقل.",
      pwMismatch: "كلمتا المرور غير متطابقتين.",
      pwStrengthWeak: "ضعيفة (أقل من 10 أحرف)",
      pwStrengthMed: "متوسطة",
      pwStrengthStrong: "قوية",
      captureTitle: "حفظ الحساب الحالي في الخزنة المشفّرة",
      accountLabel: "اسم تعريفي للحساب (مثلاً: حسابي الأساسي)",
      accountNote: "ملاحظة اختيارية",
      saveBtn: "حفظ وتشفير",
      confirmDeleteTitle: "تأكيد الحذف",
      confirmDeleteBody: "هل تريد حذف هذا الحساب نهائياً من الخزنة المشفّرة؟",
      cancelBtn: "إلغاء",
      confirmBtn: "نعم، متأكد",
      activityTitle: "سجل الجلسة المؤقت (في الذاكرة فقط)",
      activityEmpty: "لا توجد عمليات مسجلة بعد.",
      settingsTitle: "الأمان والإعدادات",
      changePwTitle: "تغيير كلمة المرور الرئيسية",
      oldPw: "كلمة المرور الحالية",
      newPw: "كلمة المرور الجديدة (10 أحرف على الأقل)",
      updateSettingsBtn: "حفظ الإعدادات",
      changePwBtn: "تحديث كلمة المرور",
      vaultPathLabel: "مسار الخزنة المشفّرة",
      exeOverridesTitle: "مسار تنفيذي مخصص (اختياري)",
      savedOk: "تم الحفظ بنجاح",
      switchedOk: "تم التبديل بنجاح",
      addNewOk: "تم تنظيف الجلسة الحالية، يمكنك الآن تسجيل الدخول لحساب جديد.",
      capturedOk: "تم حفظ الحساب وتشفيره داخل الخزنة.",
      deletedOk: "تم حذف الحساب وتصفير ملفه.",
      lockedOk: "تم قفل الخزنة ومسح المفاتيح من الذاكرة.",
    },
    en: {
      subtitle: "100% Local Encrypted Account Switcher",
      badgeOffline: "100% Offline — Zero Network",
      vaultLockedPill: "Vault Locked",
      vaultUnlockedPill: "Vault Unlocked",
      vaultNewPill: "First Setup",
      btnActivity: "Session Log",
      btnSettings: "Security & Settings",
      btnLock: "Lock Vault",
      setupTitle: "Create Encrypted Vault",
      setupDesc: "Zero plaintext sessions or tokens are stored on disk. Everything is encrypted locally with AES-256-GCM and Argon2id.",
      masterPassword: "Master Password (minimum 10 characters)",
      confirmPassword: "Confirm Password",
      dpapiBindLabel: "Bind vault to current Windows account (DPAPI) — prevents decryption on another PC even with the password",
      btnCreateVault: "Create & Secure Vault",
      unlockTitle: "Vault Locked",
      unlockDesc: "Enter your master password to decrypt the index and account sessions in RAM only.",
      btnUnlockVault: "Unlock Vault",
      secZeroNet: "Zero Network",
      secZeroNetSub: "No updates, no crash uploads",
      secKdfSub: "Argon2id (128 MiB)",
      secZeroPlain: "Zero Plaintext",
      secZeroPlainSub: "Decrypted in RAM only",
      platformsTitle: "Platforms",
      btnCapture: "Save Current Account",
      btnAddNew: "Add New Account",
      btnLaunch: "Launch",
      btnClose: "Close",
      steamOfflineLabel: "Start Steam in Offline Mode when switching",
      steamAutoNote: "VaultSwitch reads Steam accounts directly from loginusers.vdf and updates AutoLoginUser safely.",
      installed: "Installed",
      notInstalled: "Not found",
      running: "Running",
      stopped: "Stopped",
      switchBtn: "Switch Account",
      deleteBtn: "Delete",
      activeTag: "Active",
      emptyGeneric: "No saved accounts for this platform. Sign in on the launcher then click 'Save Current Account'.",
      emptySteam: "No Steam accounts found in loginusers.vdf.",
      autoLockLabel: "Auto-lock idle timeout (minutes):",
      pwWeak: "Password must be at least 10 characters.",
      pwMismatch: "Passwords do not match.",
      pwStrengthWeak: "Weak (under 10 characters)",
      pwStrengthMed: "Medium",
      pwStrengthStrong: "Strong",
      captureTitle: "Save Current Session to Encrypted Vault",
      accountLabel: "Account Label (e.g. Main Account)",
      accountNote: "Optional note",
      saveBtn: "Encrypt & Save",
      confirmDeleteTitle: "Confirm Deletion",
      confirmDeleteBody: "Permanently remove this encrypted account from the vault?",
      cancelBtn: "Cancel",
      confirmBtn: "Confirm",
      activityTitle: "In-Memory Session Log (Not Saved to Disk)",
      activityEmpty: "No session events recorded yet.",
      settingsTitle: "Security & Settings",
      changePwTitle: "Change Master Password",
      oldPw: "Current Password",
      newPw: "New Password (min 10 characters)",
      updateSettingsBtn: "Save Settings",
      changePwBtn: "Update Password",
      vaultPathLabel: "Encrypted Vault Path",
      exeOverridesTitle: "Custom Executable Override (Optional)",
      savedOk: "Saved successfully",
      switchedOk: "Switched successfully",
      addNewOk: "Active session cleared. Sign in to the new account and save it.",
      capturedOk: "Account encrypted and saved to vault.",
      deletedOk: "Account securely deleted.",
      lockedOk: "Vault locked and keys wiped from memory.",
    },
  };

  const state = {
    lang: "ar",
    csrf: "",
    vault: null,
    config: null,
    security: null,
    platforms: [],
    activePlatformId: "steam",
    accounts: [],
  };

  const $ = (id) => document.getElementById(id);

  function t(key) {
    return (I18N[state.lang] && I18N[state.lang][key]) || I18N.ar[key] || key;
  }

  function applyTranslations() {
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === "ar" ? "rtl" : "ltr";
    $("btn-lang").textContent = state.lang === "ar" ? "EN" : "عربي";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (k) el.textContent = t(k);
    });
  }

  function toast(msg, isError = false) {
    const stack = $("toast-stack");
    const div = document.createElement("div");
    div.className = `toast ${isError ? "toast-err" : "toast-ok"}`;
    div.textContent = msg;
    stack.appendChild(div);
    setTimeout(() => div.remove(), 4200);
  }

  async function api(path, method = "GET", body = null) {
    const headers = {};
    if (method !== "GET") {
      headers["Content-Type"] = "application/json";
      headers["X-Vault-CSRF"] = state.csrf;
    }
    const resp = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (resp.status === 423) {
      await refreshAll();
      throw new Error(data.error || "Vault is locked");
    }
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function openModal(title, renderBodyFn) {
    $("modal-title").textContent = title;
    const body = $("modal-body");
    body.innerHTML = "";
    renderBodyFn(body);
    $("modal-backdrop").classList.remove("hidden");
  }

  function closeModal() {
    $("modal-backdrop").classList.add("hidden");
    $("modal-body").innerHTML = "";
  }

  function updateTopbarState() {
    const v = state.vault || {};
    const pill = $("vault-state-pill");
    if (!v.initialized) {
      pill.textContent = t("vaultNewPill");
    } else if (v.unlocked) {
      pill.textContent = t("vaultUnlockedPill");
    } else {
      pill.textContent = t("vaultLockedPill");
    }

    const unlocked = Boolean(v.unlocked);
    $("btn-lock").classList.toggle("hidden", !unlocked);
    $("btn-activity").classList.toggle("hidden", !unlocked);
    $("btn-settings").classList.toggle("hidden", !v.initialized);

    $("view-setup").classList.toggle("hidden", Boolean(v.initialized));
    $("view-unlock").classList.toggle("hidden", !v.initialized || unlocked);
    $("view-dashboard").classList.toggle("hidden", !unlocked);

    if (state.config) {
      $("auto-lock-indicator").textContent = `${t("autoLockLabel")} ${state.config.auto_lock_minutes}`;
      $("chk-steam-offline").checked = Boolean(state.config.steam_offline_mode);
    }
    if (v.dpapi_supported === false) {
      $("setup-dpapi").checked = false;
      $("setup-dpapi-row").classList.add("hidden");
    }
  }

  function renderPlatforms() {
    const nav = $("platform-list");
    nav.innerHTML = "";
    for (const p of state.platforms) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `platform-item ${p.id === state.activePlatformId ? "active" : ""}`;
      btn.addEventListener("click", async () => {
        state.activePlatformId = p.id;
        renderPlatforms();
        await loadActiveAccounts();
      });

      const left = document.createElement("div");
      left.className = "platform-item-left";

      const dot = document.createElement("span");
      dot.className = "platform-dot";
      dot.style.background = p.accent || "#3b82f6";
      dot.textContent = (p.name || p.id).slice(0, 2).toUpperCase();

      const label = document.createElement("span");
      label.className = "platform-label";
      label.textContent = state.lang === "ar" ? p.name_ar || p.name : p.name;

      left.append(dot, label);

      const count = document.createElement("span");
      count.className = "platform-count";
      count.textContent = p.account_count === null ? "-" : String(p.account_count);

      btn.append(left, count);
      nav.appendChild(btn);
    }
  }

  function renderActivePlatformHeader() {
    const p = state.platforms.find((x) => x.id === state.activePlatformId) || state.platforms[0];
    if (!p) return;

    const badge = $("active-platform-badge");
    badge.style.background = p.accent || "#3b82f6";
    badge.textContent = (p.name || p.id).slice(0, 2).toUpperCase();
    $("active-platform-name").textContent = state.lang === "ar" ? `${p.name_ar} (${p.name})` : p.name;

    const meta = $("active-platform-meta");
    meta.innerHTML = "";
    const inst = document.createElement("span");
    inst.className = `status-chip ${p.installed ? "status-ok" : "status-muted"}`;
    inst.textContent = p.installed ? t("installed") : t("notInstalled");

    const run = document.createElement("span");
    run.className = `status-chip ${p.running ? "status-ok" : "status-muted"}`;
    run.textContent = p.running ? t("running") : t("stopped");
    meta.append(inst, run);

    const isSteam = p.handler === "steam";
    $("btn-capture").classList.toggle("hidden", isSteam);
    $("steam-options-bar").classList.toggle("hidden", !isSteam);
  }

  function renderAccounts() {
    renderActivePlatformHeader();
    const grid = $("accounts-grid");
    const empty = $("accounts-empty");
    grid.innerHTML = "";

    const p = state.platforms.find((x) => x.id === state.activePlatformId);
    if (!state.accounts.length) {
      empty.textContent = p && p.handler === "steam" ? t("emptySteam") : t("emptyGeneric");
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    for (const acc of state.accounts) {
      const card = document.createElement("article");
      card.className = `account-card ${acc.is_active ? "active-account" : ""}`;

      const head = document.createElement("div");
      head.className = "account-head";

      const info = document.createElement("div");
      const name = document.createElement("div");
      name.className = "account-name";
      name.textContent = acc.label || acc.account_name || acc.id;

      const sub = document.createElement("div");
      sub.className = "account-sub";
      sub.textContent = acc.steam_id
        ? `${acc.account_name || ""} • ${acc.steam_id}`
        : (acc.updated_at || acc.created_at || "");
      info.append(name, sub);
      head.appendChild(info);

      if (acc.is_active) {
        const tag = document.createElement("span");
        tag.className = "status-chip status-ok";
        tag.textContent = t("activeTag");
        head.appendChild(tag);
      }

      card.appendChild(head);

      if (acc.note) {
        const note = document.createElement("div");
        note.className = "account-note";
        note.textContent = acc.note;
        card.appendChild(note);
      }

      const actions = document.createElement("div");
      actions.className = "account-actions";

      const swBtn = document.createElement("button");
      swBtn.type = "button";
      swBtn.className = "btn btn-primary";
      swBtn.textContent = t("switchBtn");
      swBtn.addEventListener("click", () => handleSwitch(acc.id));
      actions.appendChild(swBtn);

      if (!acc.steam_id) {
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-danger-outline";
        delBtn.textContent = t("deleteBtn");
        delBtn.addEventListener("click", () => handleDelete(acc.id));
        actions.appendChild(delBtn);
      }

      card.appendChild(actions);
      grid.appendChild(card);
    }
  }

  async function loadActiveAccounts() {
    if (!state.vault || !state.vault.unlocked) return;
    try {
      const res = await api(`/api/platforms/${encodeURIComponent(state.activePlatformId)}/accounts`);
      state.accounts = res.accounts || [];
      renderAccounts();
    } catch (err) {
      toast(err.message, true);
    }
  }

  async function refreshAll() {
    const boot = await api("/api/bootstrap");
    state.csrf = boot.csrf_token;
    state.vault = boot.vault;
    state.config = boot.config;
    state.security = boot.security;
    if (boot.config && boot.config.language) {
      state.lang = boot.config.language;
    }
    applyTranslations();
    updateTopbarState();

    if (state.vault.unlocked) {
      const platRes = await api("/api/platforms");
      state.platforms = platRes.platforms || [];
      if (!state.platforms.some((p) => p.id === state.activePlatformId) && state.platforms.length) {
        state.activePlatformId = state.platforms[0].id;
      }
      renderPlatforms();
      await loadActiveAccounts();
    }
  }

  async function handleSwitch(accountId) {
    try {
      const payload = { account_id: accountId, auto_start: true };
      if (state.activePlatformId === "steam") {
        payload.offline_mode = $("chk-steam-offline").checked;
      }
      await api(`/api/platforms/${encodeURIComponent(state.activePlatformId)}/switch`, "POST", payload);
      toast(t("switchedOk"));
      await refreshAll();
    } catch (err) {
      toast(err.message, true);
    }
  }

  function handleDelete(accountId) {
    openModal(t("confirmDeleteTitle"), (body) => {
      const p = document.createElement("p");
      p.textContent = t("confirmDeleteBody");
      const row = document.createElement("div");
      row.className = "account-actions";

      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn btn-ghost";
      cancel.textContent = t("cancelBtn");
      cancel.addEventListener("click", closeModal);

      const confirm = document.createElement("button");
      confirm.type = "button";
      confirm.className = "btn btn-danger-outline";
      confirm.textContent = t("confirmBtn");
      confirm.addEventListener("click", async () => {
        try {
          await api(`/api/accounts/${encodeURIComponent(accountId)}`, "DELETE");
          closeModal();
          toast(t("deletedOk"));
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      });

      row.append(confirm, cancel);
      body.append(p, row);
    });
  }

  function openCaptureModal() {
    openModal(t("captureTitle"), (body) => {
      const form = document.createElement("form");
      form.className = "stack-md";

      const f1 = document.createElement("label");
      f1.className = "field";
      const s1 = document.createElement("span");
      s1.textContent = t("accountLabel");
      const i1 = document.createElement("input");
      i1.type = "text";
      i1.required = true;
      f1.append(s1, i1);

      const f2 = document.createElement("label");
      f2.className = "field";
      const s2 = document.createElement("span");
      s2.textContent = t("accountNote");
      const i2 = document.createElement("input");
      i2.type = "text";
      f2.append(s2, i2);

      const sub = document.createElement("button");
      sub.type = "submit";
      sub.className = "btn btn-primary btn-lg";
      sub.textContent = t("saveBtn");

      form.append(f1, f2, sub);
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await api(`/api/platforms/${encodeURIComponent(state.activePlatformId)}/capture`, "POST", {
            label: i1.value.trim(),
            note: i2.value.trim(),
          });
          closeModal();
          toast(t("capturedOk"));
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      });
      body.appendChild(form);
      setTimeout(() => i1.focus(), 30);
    });
  }

  async function openActivityModal() {
    try {
      const res = await api("/api/activity");
      openModal(t("activityTitle"), (body) => {
        const entries = res.entries || [];
        if (!entries.length) {
          const p = document.createElement("p");
          p.className = "hint";
          p.textContent = t("activityEmpty");
          body.appendChild(p);
          return;
        }
        const table = document.createElement("table");
        table.className = "log-table";
        table.innerHTML = "<thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Status</th></tr></thead>";
        const tbody = document.createElement("tbody");
        for (const item of entries) {
          const tr = document.createElement("tr");
          for (const key of ["timestamp", "action", "target", "status"]) {
            const td = document.createElement("td");
            td.textContent = item[key] || "";
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
        }
        table.appendChild(tbody);
        body.appendChild(table);
      });
    } catch (err) {
      toast(err.message, true);
    }
  }

  function openSettingsModal() {
    openModal(t("settingsTitle"), (body) => {
      const secList = document.createElement("ul");
      secList.className = "audit-list";
      const rows = [
        ["Network / Telemetry", "100% Offline (Zero Requests)"],
        ["Encryption", "AES-256-GCM + Argon2id (128 MiB)"],
        ["Windows DPAPI", state.vault?.dpapi_bound ? "Enabled" : "Disabled"],
        ["Plaintext Session Cache", "None (RAM-only decrypt)"],
        [t("vaultPathLabel"), state.vault?.vault_dir || ""],
      ];
      for (const [k, v] of rows) {
        const li = document.createElement("li");
        const sk = document.createElement("strong");
        sk.textContent = k;
        const sv = document.createElement("span");
        sv.textContent = v;
        li.append(sk, sv);
        secList.appendChild(li);
      }
      body.appendChild(secList);

      const settingsForm = document.createElement("form");
      settingsForm.className = "stack-md";
      const fTimeout = document.createElement("label");
      fTimeout.className = "field";
      const sTimeout = document.createElement("span");
      sTimeout.textContent = t("autoLockLabel");
      const iTimeout = document.createElement("input");
      iTimeout.type = "number";
      iTimeout.min = "1";
      iTimeout.max = "120";
      iTimeout.value = String(state.config?.auto_lock_minutes || 5);
      fTimeout.append(sTimeout, iTimeout);

      const activePlat = state.platforms.find((x) => x.id === state.activePlatformId);
      let iExe = null;
      if (activePlat) {
        const fExe = document.createElement("label");
        fExe.className = "field";
        const sExe = document.createElement("span");
        sExe.textContent = `${t("exeOverridesTitle")} (${activePlat.name})`;
        iExe = document.createElement("input");
        iExe.type = "text";
        iExe.value = activePlat.exe_override || "";
        iExe.placeholder = activePlat.exe_path || "";
        fExe.append(sExe, iExe);
        settingsForm.appendChild(fExe);
      }

      const saveSettingsBtn = document.createElement("button");
      saveSettingsBtn.type = "submit";
      saveSettingsBtn.className = "btn btn-primary";
      saveSettingsBtn.textContent = t("updateSettingsBtn");
      settingsForm.prepend(fTimeout);
      settingsForm.appendChild(saveSettingsBtn);
      settingsForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          const patch = { auto_lock_minutes: Number(iTimeout.value) || 5 };
          if (activePlat && iExe) {
            const overrides = { ...(state.config?.platform_exe_overrides || {}) };
            overrides[activePlat.id] = iExe.value.trim();
            patch.platform_exe_overrides = overrides;
          }
          await api("/api/settings", "POST", patch);
          toast(t("savedOk"));
          await refreshAll();
          closeModal();
        } catch (err) {
          toast(err.message, true);
        }
      });
      body.appendChild(settingsForm);

      const pwForm = document.createElement("form");
      pwForm.className = "stack-md";
      const h4 = document.createElement("h4");
      h4.style.margin = "8px 0 0";
      h4.textContent = t("changePwTitle");

      const fOld = document.createElement("label");
      fOld.className = "field";
      fOld.innerHTML = `<span></span><input type="password" required />`;
      fOld.querySelector("span").textContent = t("oldPw");

      const fNew = document.createElement("label");
      fNew.className = "field";
      fNew.innerHTML = `<span></span><input type="password" minlength="10" required />`;
      fNew.querySelector("span").textContent = t("newPw");

      const chBtn = document.createElement("button");
      chBtn.type = "submit";
      chBtn.className = "btn btn-secondary";
      chBtn.textContent = t("changePwBtn");

      pwForm.append(h4, fOld, fNew, chBtn);
      pwForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await api("/api/vault/change-password", "POST", {
            old_password: fOld.querySelector("input").value,
            new_password: fNew.querySelector("input").value,
          });
          toast(t("savedOk"));
          closeModal();
        } catch (err) {
          toast(err.message, true);
        }
      });
      body.appendChild(pwForm);
    });
  }

  function updateStrengthMeter() {
    const pw = $("setup-pw").value;
    const fill = $("setup-strength-fill");
    const text = $("setup-strength-text");
    if (pw.length < 10) {
      fill.style.width = `${Math.min(30, pw.length * 3)}%`;
      fill.style.background = "#ef4444";
      text.textContent = t("pwStrengthWeak");
    } else if (pw.length < 14) {
      fill.style.width = "65%";
      fill.style.background = "#f59e0b";
      text.textContent = t("pwStrengthMed");
    } else {
      fill.style.width = "100%";
      fill.style.background = "#10b981";
      text.textContent = t("pwStrengthStrong");
    }
  }

  function bindEvents() {
    $("setup-pw").addEventListener("input", updateStrengthMeter);

    $("form-setup").addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = $("setup-pw").value;
      const pw2 = $("setup-pw2").value;
      if (pw.length < 10) return toast(t("pwWeak"), true);
      if (pw !== pw2) return toast(t("pwMismatch"), true);
      try {
        await api("/api/vault/init", "POST", {
          password: pw,
          dpapi_bound: $("setup-dpapi").checked,
        });
        $("setup-pw").value = "";
        $("setup-pw2").value = "";
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("form-unlock").addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = $("unlock-pw").value;
      try {
        await api("/api/vault/unlock", "POST", { password: pw });
        $("unlock-pw").value = "";
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-lock").addEventListener("click", async () => {
      try {
        await api("/api/vault/lock", "POST", {});
        toast(t("lockedOk"));
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-lang").addEventListener("click", async () => {
      const next = state.lang === "ar" ? "en" : "ar";
      state.lang = next;
      applyTranslations();
      renderPlatforms();
      renderAccounts();
      try {
        await api("/api/settings", "POST", { language: next });
      } catch (_) {}
    });

    $("btn-capture").addEventListener("click", openCaptureModal);
    $("btn-activity").addEventListener("click", openActivityModal);
    $("btn-settings").addEventListener("click", openSettingsModal);
    $("modal-close").addEventListener("click", closeModal);
    $("modal-backdrop").addEventListener("click", (e) => {
      if (e.target === $("modal-backdrop")) closeModal();
    });

    $("btn-add-new").addEventListener("click", async () => {
      try {
        await api(`/api/platforms/${encodeURIComponent(state.activePlatformId)}/add-new`, "POST", {
          auto_start: true,
        });
        toast(t("addNewOk"));
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-launch").addEventListener("click", async () => {
      try {
        await api(`/api/platforms/${encodeURIComponent(state.activePlatformId)}/launch`, "POST", {});
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("btn-close-proc").addEventListener("click", async () => {
      try {
        await api(`/api/platforms/${encodeURIComponent(state.activePlatformId)}/close`, "POST", {});
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("chk-steam-offline").addEventListener("change", async (e) => {
      try {
        await api("/api/settings", "POST", { steam_offline_mode: e.target.checked });
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    bindEvents();
    try {
      await refreshAll();
    } catch (err) {
      toast(err.message, true);
    }
  });
})();

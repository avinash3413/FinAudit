/* FinAudit Audit Workbench — Interactive Bounding Boxes, Bitemporal Preview & Live SSE Trace */

const state = {
  auditByFile: { ...(window.__INITIAL_STATE__.auditByFile || {}) },
  uploadedAudits: (window.__INITIAL_STATE__.audits || []).filter((a) => !a.is_demo),
  activeAudit: null,
  activeField: null,
  recon: window.__INITIAL_STATE__.recon || null,
  reconFilter: 'ALL',
  kpis: window.__INITIAL_STATE__.kpis || {},
  policyState: window.__INITIAL_STATE__.policyState || { active_policy: null, versions: [], proposals: [], fixtures: [] },
  savedResolutions: { ...(window.__INITIAL_STATE__.savedResolutions || {}) },
  activeProposalId: null,
  workProducts: { agent: '', recon: '' },
  activeStreams: { agent: null, recon: null },
  activeStreamTargets: { agent: null, recon: null },
  auditReqSeq: 0,
  pinnedField: null,
  previewState: null,
  dpdpShield: true,
  activeRole: 'partner_ca',
  activeInspectorSubtab: 'proof',
};

function getActiveDrc01cPct() {
  const pct =
    state.policyState &&
    state.policyState.active_policy &&
    state.policyState.active_policy.parameters &&
    state.policyState.active_policy.parameters.drc01c &&
    state.policyState.active_policy.parameters.drc01c.variance_pct;
  return Number.isFinite(Number(pct)) ? Number(pct) : 20;
}

function getCurrentActivePolicyVersion() {
  return (
    (state.policyState && state.policyState.active_policy && state.policyState.active_policy.version_id) ||
    (state.kpis && state.kpis.active_policy_version) ||
    'v1.0'
  );
}

function cleanUploadDisplayName(filename) {
  return String(filename || '').replace(/^[0-9a-f]{8}_/, '') || String(filename || '');
}

function apiFetch(url, opts = {}) {
  const headers = new Headers(opts.headers || {});
  headers.set('X-FinAudit-Role', state.activeRole);
  return fetch(url, { ...opts, headers });
}

function toggleDpdpShield() {
  state.dpdpShield = !state.dpdpShield;
  syncTrustControls();
  setStatus(
    state.dpdpShield
      ? 'DPDP Shield ON — extracted PII & remittance fields masked in server memory before Neon reasoning & web search.'
      : 'DPDP Shield OFF — unmasked extracted fields permitted in reasoning prompts.'
  );
}

function setActorRole(role) {
  state.activeRole = role === 'junior_associate' ? 'junior_associate' : 'partner_ca';
  syncTrustControls();
  renderPolicyState();
  setStatus(
    state.activeRole === 'junior_associate'
      ? 'Switched to Junior Associate (Maker) — Approve, Reject & Rollback locked by Maker-Checker RBAC.'
      : 'Switched to Partner CA (Approver) — full sign-off and rollback authority active.'
  );
}

function syncTrustControls() {
  const dpdpBtn = document.getElementById('btn-dpdp-toggle');
  const dpdpDot = document.getElementById('dpdp-toggle-dot');
  const dpdpLbl = document.getElementById('dpdp-toggle-label');
  if (dpdpBtn && dpdpDot && dpdpLbl) {
    dpdpBtn.className = `dpdp-pill ${state.dpdpShield ? 'dpdp-pill-on' : 'dpdp-pill-off'}`;
    dpdpBtn.setAttribute('aria-pressed', String(state.dpdpShield));
    dpdpDot.className = `w-1.5 h-1.5 rounded-full ${state.dpdpShield ? 'bg-[#0E9F6E]' : 'bg-[#8792A2]'}`;
    dpdpLbl.textContent = state.dpdpShield ? 'DPDP Shield: ON' : 'DPDP Shield: OFF';
  }
  const roleSwitcher = document.getElementById('role-switcher');
  if (roleSwitcher) {
    roleSwitcher.title = 'Simulated roles (demo). Production: SSO/IAP identity, not a client header.';
  }
  const btnJr = document.getElementById('role-btn-junior');
  const btnPa = document.getElementById('role-btn-partner');
  const isJr = state.activeRole === 'junior_associate';
  if (btnJr) {
    btnJr.classList.toggle('role-active', isJr);
    btnJr.setAttribute('aria-pressed', String(isJr));
  }
  if (btnPa) {
    btnPa.classList.toggle('role-active', !isJr);
    btnPa.setAttribute('aria-pressed', String(!isJr));
  }

  const mcBanner = document.getElementById('maker-checker-banner');
  const mcTag = document.getElementById('maker-checker-role-tag');
  if (mcBanner) {
    mcBanner.className = `rounded-[6px] px-2.5 py-2 text-[11px] font-medium ${isJr ? 'maker-checker-locked' : 'maker-checker-active'}`;
    mcBanner.textContent = isJr
      ? 'Maker-Checker Violation Guard · Junior Associate can audit & stage circulars, but Partner CA sign-off is required to approve, reject, or roll back.'
      : 'Partner CA Approver active — authorized to commit, reject & roll back policy versions.';
  }
  if (mcTag) {
    mcTag.className = `text-[10px] font-mono font-semibold ${isJr ? 'text-[#B54708]' : 'text-[#0E9F6E]'}`;
    mcTag.textContent = isJr ? 'Junior Associate' : 'Partner CA';
  }
  const resetBtn = document.getElementById('btn-reset-v1');
  if (resetBtn) {
    resetBtn.disabled = isJr;
    resetBtn.title = isJr ? 'Partner CA sign-off required to roll back policy versions' : 'Reset active policy to baseline v1.0';
  }
}

async function resetDemoSession() {
  const btn = document.getElementById('btn-demo-reset');
  const orig = btn ? btn.textContent : '';
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Resetting…';
  }
  closeAgentStream('agent', { silent: true });
  closeAgentStream('recon', { silent: true });
  setStatus('Resetting demo session to baseline v1.0…', 0);
  try {
    const res = await apiFetch('/api/demo/reset', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    setStatus('Demo session reset to baseline v1.0.');
    window.location.reload();
  } catch (err) {
    setStatus(`Reset failed: ${err.message}`);
    showToast(err.message, 'error', 'Demo reset failed');
    if (btn) {
      btn.disabled = false;
      btn.textContent = orig || 'Reset demo';
    }
  }
}

function downloadAuditPack(kind) {
  if (kind === 'invoice') {
    if (!state.activeAudit) return;
    window.location.href = `/api/invoices/${encodeURIComponent(state.activeAudit.audit_id)}/audit-pack`;
    setStatus(`Downloading CA Audit Pack (.zip) for ${state.activeAudit.extraction.invoice_no || state.activeAudit.audit_id}…`);
  } else if (kind === 'reconciliation') {
    if (!state.recon) return;
    window.location.href = `/api/reconciliation/${encodeURIComponent(state.recon.run_id)}/audit-pack`;
    setStatus(`Downloading Reconciliation CA Audit Pack (.zip) for ${state.recon.run_id}…`);
  }
}

function fmtINR(num) {
  const n = Number(num || 0);
  const sign = n < 0 ? '-' : '';
  const abs = Math.abs(n);
  const hasPaise = Math.abs(abs - Math.round(abs)) > 1e-6;
  return sign + '₹' + abs.toLocaleString('en-IN', {
    minimumFractionDigits: hasPaise ? 2 : 0,
    maximumFractionDigits: 2,
  });
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const SAFE_MD_TAGS = new Set([
  'P', 'BR', 'HR',
  'H1', 'H2', 'H3', 'H4', 'H5', 'H6',
  'STRONG', 'B', 'EM', 'I', 'DEL', 'S', 'CODE', 'PRE', 'BLOCKQUOTE',
  'UL', 'OL', 'LI',
  'TABLE', 'THEAD', 'TBODY', 'TFOOT', 'TR', 'TH', 'TD',
  'A', 'SPAN', 'SUP', 'SUB',
]);

const DROP_SUBTREE_TAGS = new Set([
  'SCRIPT', 'STYLE', 'IFRAME', 'OBJECT', 'EMBED', 'APPLET',
  'SVG', 'MATH', 'FORM', 'INPUT', 'BUTTON', 'TEXTAREA', 'SELECT',
  'TEMPLATE', 'NOSCRIPT', 'META', 'LINK', 'BASE',
]);

function isSafeHttpUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return false;
  const trimmed = rawUrl.trim();
  if (!/^https?:\/\//i.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch (_) {
    return false;
  }
}

function sanitizeHtml(rawHtml) {
  let html = String(rawHtml ?? '');
  if (window.DOMPurify && typeof window.DOMPurify.sanitize === 'function') {
    html = window.DOMPurify.sanitize(html, {
      ALLOWED_TAGS: Array.from(SAFE_MD_TAGS).map((t) => t.toLowerCase()),
      ALLOWED_ATTR: ['href', 'title', 'colspan', 'rowspan', 'align'],
      ALLOW_DATA_ATTR: false,
    });
  }
  if (typeof DOMParser === 'undefined') {
    return escapeHtml(html);
  }
  const doc = new DOMParser().parseFromString(html, 'text/html');
  function cleanNode(parent) {
    Array.from(parent.childNodes).forEach((node) => {
      if (node.nodeType === Node.COMMENT_NODE) {
        parent.removeChild(node);
        return;
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      const tag = node.tagName.toUpperCase();
      if (DROP_SUBTREE_TAGS.has(tag)) {
        parent.removeChild(node);
        return;
      }
      if (!SAFE_MD_TAGS.has(tag)) {
        cleanNode(node);
        while (node.firstChild) {
          parent.insertBefore(node.firstChild, node);
        }
        parent.removeChild(node);
        return;
      }
      const origAttrs = Array.from(node.attributes).map((a) => [a.name, a.value]);
      origAttrs.forEach(([name]) => node.removeAttribute(name));
      origAttrs.forEach(([name, val]) => {
        const lower = name.toLowerCase();
        if (tag === 'A' && lower === 'href') {
          if (isSafeHttpUrl(val)) {
            node.setAttribute('href', val.trim());
            node.setAttribute('target', '_blank');
            node.setAttribute('rel', 'noopener noreferrer');
          }
        } else if (lower === 'title') {
          node.setAttribute('title', val);
        } else if ((tag === 'TD' || tag === 'TH') && (lower === 'colspan' || lower === 'rowspan')) {
          const n = parseInt(val, 10);
          if (Number.isFinite(n) && n >= 1 && n <= 20) {
            node.setAttribute(lower, String(n));
          }
        } else if ((tag === 'TD' || tag === 'TH') && lower === 'align') {
          if (['left', 'center', 'right'].includes(val.toLowerCase())) {
            node.setAttribute('align', val.toLowerCase());
          }
        }
      });
      cleanNode(node);
    });
  }
  cleanNode(doc.body);
  return doc.body.innerHTML;
}

function renderMd(text) {
  if (window.marked && typeof window.marked.parse === 'function') {
    return sanitizeHtml(window.marked.parse(String(text || '')));
  }
  return '<pre>' + escapeHtml(text || '') + '</pre>';
}

let _statusTimer = null;
function setStatus(msg, persistMs = 4500) {
  const el = document.getElementById('global-status');
  if (!el) return;
  if (_statusTimer) {
    clearTimeout(_statusTimer);
    _statusTimer = null;
  }
  el.textContent = msg || '';
  if (msg && persistMs > 0) {
    _statusTimer = setTimeout(() => {
      if (el.textContent === msg) el.textContent = '';
    }, persistMs);
  }
}

function showToast(message, variant = 'error', title = '') {
  const stack = document.getElementById('toast-stack');
  if (!stack) {
    setStatus(title ? `${title}: ${message}` : String(message || ''), 6500);
    return;
  }
  while (stack.children.length >= 3) {
    stack.removeChild(stack.firstElementChild);
  }
  const toast = document.createElement('div');
  const toneCls = variant === 'warn' ? 'fa-toast-warn' : variant === 'info' ? 'fa-toast-info' : 'fa-toast-error';
  toast.className = `fa-toast ${toneCls}`;
  toast.setAttribute('role', 'alert');

  const content = document.createElement('div');
  content.className = 'min-w-0 flex-1';
  if (title) {
    const titleEl = document.createElement('div');
    titleEl.className = 'fa-toast-title';
    titleEl.textContent = title;
    content.appendChild(titleEl);
  }
  const bodyEl = document.createElement('div');
  bodyEl.className = 'fa-toast-body';
  bodyEl.textContent = String(message || '');
  content.appendChild(bodyEl);

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'fa-toast-close';
  closeBtn.setAttribute('aria-label', 'Dismiss notification');
  closeBtn.textContent = '×';

  let dismissTimer = null;
  const dismiss = () => {
    if (dismissTimer) clearTimeout(dismissTimer);
    if (toast.parentElement) toast.parentElement.removeChild(toast);
  };
  closeBtn.addEventListener('click', dismiss);
  toast.addEventListener('mouseenter', () => {
    if (dismissTimer) {
      clearTimeout(dismissTimer);
      dismissTimer = null;
    }
  });
  toast.addEventListener('mouseleave', () => {
    dismissTimer = setTimeout(dismiss, 3500);
  });

  toast.appendChild(content);
  toast.appendChild(closeBtn);
  stack.appendChild(toast);
  dismissTimer = setTimeout(dismiss, 7000);
}

function normInvKeyClient(invNo) {
  let s = String(invNo || '').trim().toUpperCase();
  if (!s) return '';
  s = s.replace(/^(FY\s*)?20?\d{2}[-/]\d{2,4}[-/_]?/, '');
  const tokens = s.split(/[/\-_\s]+/).filter(Boolean);
  const noise = new Set(['INV', 'INVOICE', 'BILL', 'TAX', 'FY', '2024', '2025', '2026', '2027', '24', '25', '26', '27']);
  const filtered = tokens.filter((t) => !noise.has(t));
  const arr = filtered.length ? filtered : tokens;
  const last = arr[arr.length - 1] || '';
  return /^\d+$/.test(last) ? String(parseInt(last, 10)) : arr.join('');
}

function findReconMatchForAudit(audit) {
  if (!audit || !state.recon || !Array.isArray(state.recon.rows)) return null;
  const invKey = normInvKeyClient(audit.extraction && audit.extraction.invoice_no);
  if (!invKey) return null;
  const supGstin = ((audit.extraction && audit.extraction.supplier_gstin) || 'UNREGISTERED').trim().toUpperCase();
  return state.recon.rows.find((row) => {
    const rGstin = (row.supplier_gstin || 'UNREGISTERED').trim().toUpperCase();
    const rInvKey = normInvKeyClient(row.pr_invoice_no || row.gstr2b_invoice_no || '');
    return rInvKey && rInvKey === invKey && (rGstin === supGstin || rGstin === 'UNREGISTERED' || supGstin === 'UNREGISTERED');
  }) || null;
}

function findAuditForReconRow(row) {
  const rInvKey = normInvKeyClient(row.pr_invoice_no || row.gstr2b_invoice_no || '');
  if (!rInvKey) return null;
  const rGstin = (row.supplier_gstin || 'UNREGISTERED').trim().toUpperCase();
  const allAudits = [
    ...Object.values(state.auditByFile || {}),
    ...(state.uploadedAudits || []),
  ];
  return allAudits.find((a) => {
    const aInvKey = normInvKeyClient(a.extraction && a.extraction.invoice_no);
    const aGstin = ((a.extraction && a.extraction.supplier_gstin) || 'UNREGISTERED').trim().toUpperCase();
    return aInvKey && aInvKey === rInvKey && (aGstin === rGstin || aGstin === 'UNREGISTERED' || rGstin === 'UNREGISTERED');
  }) || null;
}

function showOptimisticDocPreview(url, title, label, isPdf = false) {
  document.getElementById('inspector-empty').classList.add('hidden');
  document.getElementById('inspector-content').classList.remove('hidden');
  const titleEl = document.getElementById('invoice-title');
  if (titleEl) titleEl.textContent = title || 'Auditing invoice…';
  const img = document.getElementById('invoice-img');
  const pdfFrame = document.getElementById('invoice-pdf');
  const overlay = document.getElementById('bbox-overlay');
  const legend = document.getElementById('bbox-legend');
  const docStage = document.getElementById('doc-stage');
  const scanOverlay = document.getElementById('doc-scanning-overlay');
  const scanLbl = document.getElementById('doc-scan-label');
  if (docStage) docStage.classList.toggle('is-pdf', isPdf);
  if (overlay) {
    overlay.innerHTML = '';
    overlay.classList.toggle('hidden', isPdf);
  }
  if (legend) legend.innerHTML = '<span class="text-[11px] text-[#697386]">Scanning document &amp; running deterministic checks…</span>';
  if (isPdf) {
    img.classList.add('hidden');
    pdfFrame.classList.remove('hidden');
    pdfFrame.src = url;
  } else {
    pdfFrame.classList.add('hidden');
    pdfFrame.src = '';
    img.classList.remove('hidden');
    img.src = url;
  }
  if (scanLbl) scanLbl.textContent = label || 'Extracting & verifying…';
  if (scanOverlay) scanOverlay.classList.remove('hidden');
}

function hideOptimisticDocPreview() {
  const scanOverlay = document.getElementById('doc-scanning-overlay');
  if (scanOverlay) scanOverlay.classList.add('hidden');
}

function renderKPIs(kpis) {
  state.kpis = kpis || state.kpis;
  const k = state.kpis;
  document.getElementById('kpi-protected').textContent = fmtINR(k.itc_protected);
  const demoCount = Number(k.demo_audited_count ?? Math.min(6, k.audited_count || 0));
  const customCount = Number(k.custom_audited_count ?? 0);
  document.getElementById('kpi-audited-count').textContent = customCount > 0
    ? `${demoCount}/6 samples · +${customCount} custom`
    : `${demoCount}/6 audited`;
  const totalRisk = k.total_itc_at_risk !== undefined
    ? Number(k.total_itc_at_risk || 0)
    : Number(k.itc_blocked_invoices || 0) + Number(k.itc_at_risk_recon || 0);
  document.getElementById('kpi-risk').textContent = fmtINR(totalRisk);
  const drcBadge = document.getElementById('kpi-drc-badge');
  if (k.drc01c_triggered) {
    drcBadge.textContent = 'DRC-01C Alert';
    drcBadge.className = 'kpi-sub-pill kpi-sub-pill-alert';
  } else {
    drcBadge.textContent = k.itc_blocked_invoices > 0 ? 'Invoices blocked' : 'No notice';
    drcBadge.className = 'kpi-sub-pill';
  }
  document.getElementById('kpi-rcm').textContent = fmtINR(k.rcm_cash_liability);
  document.getElementById('kpi-tier0').textContent = String(k.tier0_fast_path_count || 0);
  document.getElementById('kpi-tokens').textContent = `${Number(k.llm_tokens_used || 0).toLocaleString('en-IN')} LLM tok`;

  const polVer = k.active_policy_version || (state.policyState.active_policy && state.policyState.active_policy.version_id) || 'v1.0';
  const pending = Number(k.pending_policy_proposals || 0);
  const pill = document.getElementById('header-policy-pill');
  if (pill) {
    pill.textContent = pending > 0 ? `Policy ${polVer} · ${pending} Pending` : `Policy ${polVer}`;
  }
  const tabBadge = document.getElementById('tab-policy-badge');
  if (tabBadge) {
    if (pending > 0) {
      tabBadge.textContent = String(pending);
      tabBadge.classList.remove('hidden');
    } else {
      tabBadge.textContent = '';
      tabBadge.classList.add('hidden');
    }
  }
}

function switchTab(tab) {
  const isAudit = tab === 'audit';
  const isRecon = tab === 'recon';
  const isPolicy = tab === 'policy';
  document.getElementById('tab-panel-audit').classList.toggle('hidden', !isAudit);
  document.getElementById('tab-panel-recon').classList.toggle('hidden', !isRecon);
  document.getElementById('tab-panel-policy').classList.toggle('hidden', !isPolicy);

  const btnAudit = document.getElementById('tab-btn-audit');
  const btnRecon = document.getElementById('tab-btn-recon');
  const btnPolicy = document.getElementById('tab-btn-policy');
  const activeCls = 'tab-btn tab-active text-indigo-700';
  const idleCls = 'tab-btn text-slate-600';
  btnAudit.className = isAudit ? activeCls : idleCls;
  btnRecon.className = isRecon ? activeCls : idleCls;
  btnPolicy.className = (isPolicy ? activeCls : idleCls) + ' flex items-center gap-1.5';
  btnAudit.setAttribute('aria-selected', String(isAudit));
  btnRecon.setAttribute('aria-selected', String(isRecon));
  btnPolicy.setAttribute('aria-selected', String(isPolicy));
  if (isPolicy) {
    renderPolicyState();
  }
}

function switchInspectorSubtab(subtab) {
  const isAgent = subtab === 'agent';
  state.activeInspectorSubtab = isAgent ? 'agent' : 'proof';
  const proofPanel = document.getElementById('subtab-panel-proof');
  const agentPanel = document.getElementById('subtab-panel-agent');
  const proofBtn = document.getElementById('subtab-btn-proof');
  const agentBtn = document.getElementById('subtab-btn-agent');
  if (proofPanel) proofPanel.classList.toggle('hidden', isAgent);
  if (agentPanel) agentPanel.classList.toggle('hidden', !isAgent);
  if (proofBtn) {
    proofBtn.classList.toggle('subtab-active', !isAgent);
    proofBtn.setAttribute('aria-selected', String(!isAgent));
  }
  if (agentBtn) {
    agentBtn.classList.toggle('subtab-active', isAgent);
    agentBtn.setAttribute('aria-selected', String(isAgent));
  }
}

function updateAgentSubtabIndicator(status) {
  const dot = document.getElementById('subtab-agent-dot');
  if (!dot) return;
  if (status === 'streaming') {
    dot.className = 'w-1.5 h-1.5 rounded-full bg-[#635BFF] live-dot';
  } else if (status === 'ready') {
    dot.className = 'w-1.5 h-1.5 rounded-full bg-[#0E9F6E]';
  } else if (status === 'error') {
    dot.className = 'w-1.5 h-1.5 rounded-full bg-[#D92D20]';
  } else {
    dot.className = 'hidden w-1.5 h-1.5 rounded-full bg-[#0E9F6E]';
  }
}

function decisionStyle(decision) {
  if (decision === 'PASS') return 'bg-emerald-100 text-emerald-800 border border-emerald-300';
  if (decision === 'WARN_BLOCK') return 'bg-amber-100 text-amber-900 border border-amber-300';
  return 'bg-rose-100 text-rose-800 border border-rose-300';
}

function updateDemoCards() {
  document.querySelectorAll('.demo-card').forEach((card) => {
    const fn = card.dataset.filename;
    const audit = state.auditByFile[fn];
    const badge = card.querySelector('.demo-badge');
    const meta = card.querySelector('.demo-meta');
    const isActive = state.activeAudit && state.activeAudit.filename === fn;

    card.classList.toggle('is-active', isActive);
    card.classList.toggle('ring-2', isActive);
    card.classList.toggle('ring-indigo-500', isActive);
    card.classList.toggle('bg-indigo-50/50', isActive);

    if (audit) {
      const dec = audit.verification.decision;
      badge.textContent = dec;
      badge.className = 'demo-badge text-[10px] font-bold px-1.5 py-0.5 rounded shrink-0 ' + decisionStyle(dec);
      const tierShort = audit.verification.router_tier === 'TIER_0_FAST_PATH'
        ? 'Tier 0 · 0 tok'
        : audit.verification.router_tier === 'TIER_3_HUMAN_REVIEW'
          ? 'Tier 3 Escalated'
          : 'Tier 2 Vision';
      meta.innerHTML = `<span class="text-slate-600 font-medium">${escapeHtml(tierShort)}</span><span class="font-mono">${audit.latency_ms}ms</span>`;
    }
  });
  renderUploadedCards();
}

function renderUploadedCards() {
  const cardWrap = document.getElementById('uploaded-invoices-card');
  const listEl = document.getElementById('uploaded-list');
  const countEl = document.getElementById('uploaded-count');
  if (!cardWrap || !listEl) return;

  const items = state.uploadedAudits || [];
  const qCount = document.getElementById('queue-count-label');
  if (qCount) {
    qCount.textContent = items.length ? `6 samples · ${items.length} uploaded` : '6 samples';
  }
  if (!items.length) {
    cardWrap.classList.add('hidden');
    listEl.innerHTML = '';
    if (countEl) countEl.textContent = '0';
    return;
  }

  cardWrap.classList.remove('hidden');
  if (countEl) countEl.textContent = String(items.length);
  listEl.innerHTML = items.map((audit) => {
    const dec = (audit.verification && audit.verification.decision) || 'INFO';
    const isActive = state.activeAudit && state.activeAudit.audit_id === audit.audit_id;
    const tierShort = audit.verification && audit.verification.router_tier === 'TIER_0_FAST_PATH'
      ? 'Tier 0 · 0 tok'
      : audit.verification && audit.verification.router_tier === 'TIER_3_HUMAN_REVIEW'
        ? 'Tier 3 Escalated'
        : 'OCR';
    const displayFn = cleanUploadDisplayName(audit.filename);
    const subParts = [
      (audit.extraction && audit.extraction.supplier_name) || '',
      audit.extraction && audit.extraction.total_value ? fmtINR(audit.extraction.total_value) : '',
    ].filter(Boolean);
    return `
      <button type="button" onclick="openUploadedAudit('${escapeHtml(audit.audit_id)}')" class="demo-card ${isActive ? 'is-active ring-2 ring-indigo-500 bg-indigo-50/50' : ''}">
        <div class="flex items-start justify-between gap-2">
          <span class="text-xs font-semibold text-[#0A2540] leading-snug truncate">${escapeHtml(displayFn)}</span>
          <span class="demo-badge text-[10px] font-bold px-1.5 py-0.5 rounded shrink-0 ${decisionStyle(dec)}">${escapeHtml(dec)}</span>
        </div>
        <div class="text-[11px] font-mono text-[#697386] mt-0.5 truncate">${escapeHtml(subParts.join(' · ') || 'Uploaded invoice')}</div>
        <div class="text-[10px] font-mono text-[#8792A2] mt-1 flex items-center justify-between">
          <span>${escapeHtml(tierShort)}</span>
          <span>${Number(audit.latency_ms || 0)}ms</span>
        </div>
      </button>`;
  }).join('');
}

function openUploadedAudit(auditId) {
  const hit = (state.uploadedAudits || []).find((a) => a.audit_id === auditId);
  if (hit) {
    state.auditReqSeq += 1;
    renderInvoiceAudit(hit);
  }
}

async function selectOrAuditDemo(filename) {
  const existing = state.auditByFile[filename];
  if (existing) {
    state.auditReqSeq += 1;
    renderInvoiceAudit(existing);
    return;
  }
  await runDemoAudit(filename);
}

function restoreDocInspectorAfterError(prevAudit, prevPreview) {
  hideOptimisticDocPreview();
  if (prevAudit) {
    renderInvoiceAudit(prevAudit, {
      isPreview: Boolean(prevPreview),
      previewDate: prevPreview ? prevPreview.date : null,
      preserveAgent: true,
    });
    return;
  }
  const emptyEl = document.getElementById('inspector-empty');
  const contentEl = document.getElementById('inspector-content');
  const img = document.getElementById('invoice-img');
  const pdfFrame = document.getElementById('invoice-pdf');
  const overlay = document.getElementById('bbox-overlay');
  const legend = document.getElementById('bbox-legend');
  if (emptyEl) emptyEl.classList.remove('hidden');
  if (contentEl) contentEl.classList.add('hidden');
  if (img) img.src = '';
  if (pdfFrame) pdfFrame.src = '';
  if (overlay) overlay.innerHTML = '';
  if (legend) legend.innerHTML = '';
}

async function runDemoAudit(filename) {
  const reqId = ++state.auditReqSeq;
  const prevAudit = state.activeAudit;
  const prevPreview = state.previewState;
  setStatus(`Auditing ${filename}…`, 0);
  showOptimisticDocPreview(`/demo-images/${encodeURIComponent(filename)}`, filename, `Auditing ${filename}…`, false);
  try {
    const res = await apiFetch(`/api/invoices/audit-demo/${encodeURIComponent(filename)}`, { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    state.auditByFile[filename] = data.audit;
    renderKPIs(data.kpis);
    updateDemoCards();
    if (reqId !== state.auditReqSeq) {
      setStatus(`Audited ${filename} in ${data.audit.latency_ms}ms.`);
      return;
    }
    hideOptimisticDocPreview();
    renderInvoiceAudit(data.audit);
    setStatus(`Audited ${filename} in ${data.audit.latency_ms}ms.`);
  } catch (err) {
    if (reqId === state.auditReqSeq) {
      restoreDocInspectorAfterError(prevAudit, prevPreview);
    }
    setStatus(`Error: ${err.message}`);
    showToast(err.message, 'error', `Audit failed for ${filename}`);
  }
}

async function auditAllDemo() {
  const btn = document.getElementById('btn-audit-all');
  const cards = Array.from(document.querySelectorAll('#demo-list .demo-card'));
  const allFiles = cards.map((c) => c.dataset.filename).filter(Boolean);
  const pendingFiles = allFiles.filter((fn) => !state.auditByFile[fn]);
  btn.disabled = true;

  if (!pendingFiles.length) {
    btn.innerHTML = '<span class="live-dot">●</span> Re-auditing 6 samples…';
    setStatus('Running batch verification across 6 sample invoices…', 0);
    try {
      const res = await apiFetch('/api/invoices/audit-all-demo', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      (data.audits || []).forEach((a) => {
        state.auditByFile[a.filename] = a;
      });
      renderKPIs(data.kpis);
      updateDemoCards();
      if (state.activeAudit && state.auditByFile[state.activeAudit.filename]) {
        renderInvoiceAudit(state.auditByFile[state.activeAudit.filename]);
      } else if (!state.activeAudit && data.audits && data.audits.length > 0) {
        renderInvoiceAudit(data.audits[0]);
      }
      if (data.errors && data.errors.length > 0) {
        const msg = data.errors.map((e) => `${e.filename}: ${e.error}`).join('\n');
        setStatus(`Completed with ${data.errors.length} error(s).`);
        showToast(msg, 'error', 'Some sample invoices could not be audited');
      } else {
        setStatus(`All ${data.audits.length} sample invoices audited.`);
      }
    } catch (err) {
      setStatus(`Batch error: ${err.message}`);
      showToast(err.message, 'error', 'Batch audit failed');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Audit All 6 Invoices';
    }
    return;
  }

  let completed = allFiles.length - pendingFiles.length;
  const errors = [];
  btn.innerHTML = `<span class="live-dot">●</span> Auditing ${completed}/${allFiles.length}…`;
  setStatus(`Progressively auditing ${pendingFiles.length} remaining sample invoice(s)…`, 0);
  const queue = [...pendingFiles];
  async function worker() {
    while (queue.length) {
      const fn = queue.shift();
      try {
        const res = await apiFetch(`/api/invoices/audit-demo/${encodeURIComponent(fn)}`, { method: 'POST' });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        state.auditByFile[fn] = data.audit;
        renderKPIs(data.kpis);
        updateDemoCards();
        if (!state.activeAudit) renderInvoiceAudit(data.audit);
      } catch (err) {
        errors.push(`${fn}: ${err.message}`);
      } finally {
        completed += 1;
        btn.innerHTML = `<span class="live-dot">●</span> Auditing ${completed}/${allFiles.length}…`;
      }
    }
  }
  await Promise.all([worker(), worker(), worker()]);
  btn.disabled = false;
  btn.textContent = 'Audit All 6 Invoices';
  if (errors.length) {
    setStatus(`Completed with ${errors.length} error(s).`);
    showToast(errors.join('\n'), 'error', 'Some sample invoices could not be audited');
  } else {
    setStatus(`All ${allFiles.length} sample invoices audited.`);
  }
}

function renderBoundingBoxes(audit) {
  const svg = document.getElementById('bbox-overlay');
  const legend = document.getElementById('bbox-legend');
  svg.innerHTML = '';
  legend.innerHTML = '';
  state.pinnedField = null;
  const boxes = (audit.extraction && audit.extraction.bounding_boxes) || [];
  if (!boxes.length) {
    legend.innerHTML = '<span class="text-[11px] text-slate-400">No bounding boxes returned (Tier 0 cryptographic summary).</span>';
    return;
  }

  const validBoxes = boxes.filter((b) => Array.isArray(b.box_2d) && b.box_2d.length === 4);
  if (!validBoxes.length) {
    legend.innerHTML = '<span class="text-[11px] text-slate-400">No bounding boxes returned (Tier 0 cryptographic summary).</span>';
    return;
  }

  validBoxes.forEach((b) => {
    const [ymin, xmin, ymax, xmax] = b.box_2d;
    const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    rect.setAttribute('x', String(xmin));
    rect.setAttribute('y', String(ymin));
    rect.setAttribute('width', String(Math.max(8, xmax - xmin)));
    rect.setAttribute('height', String(Math.max(8, ymax - ymin)));
    rect.setAttribute('rx', '4');
    rect.setAttribute('tabindex', '0');
    rect.setAttribute('role', 'button');
    rect.setAttribute('aria-label', `${b.label || b.field_name}: ${b.value || ''}`);
    rect.setAttribute('class', `bbox-rect bbox-${b.status || 'ok'}`);
    rect.dataset.field = b.field_name;
    const title = document.createElementNS('http://www.w3.org/2000/svg', 'title');
    title.textContent = `${b.label}: ${b.value}`;
    rect.appendChild(title);
    rect.addEventListener('mouseenter', () => highlightField(b.field_name));
    rect.addEventListener('mouseleave', () => highlightField(state.pinnedField));
    rect.addEventListener('focus', () => highlightField(b.field_name));
    rect.addEventListener('blur', () => highlightField(state.pinnedField));
    rect.addEventListener('click', (e) => {
      e.stopPropagation();
      togglePinField(b.field_name);
    });
    rect.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        togglePinField(b.field_name);
      }
    });
    svg.appendChild(rect);
  });

  const severityRank = { error: 0, warn: 1, ok: 2 };
  const sortedChips = validBoxes
    .map((b, idx) => ({ b, idx, rank: severityRank[b.status] ?? 2 }))
    .sort((a, c) => (a.rank !== c.rank ? a.rank - c.rank : a.idx - c.idx));

  sortedChips.forEach(({ b }) => {
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.dataset.field = b.field_name;
    const stCls =
      b.status === 'error'
        ? 'bg-rose-50 text-rose-700 border-rose-300'
        : b.status === 'warn'
          ? 'bg-amber-50 text-amber-800 border-amber-300'
          : 'bg-emerald-50 text-emerald-700 border-emerald-200';
    chip.className = `px-2 py-0.5 rounded border text-[10px] font-semibold transition hover:brightness-95 ${stCls}`;
    chip.textContent = b.label;
    chip.addEventListener('mouseenter', () => highlightField(b.field_name));
    chip.addEventListener('mouseleave', () => highlightField(state.pinnedField));
    chip.addEventListener('click', () => togglePinField(b.field_name));
    legend.appendChild(chip);
  });
  legend.scrollLeft = 0;
}

function togglePinField(fieldName) {
  state.pinnedField = state.pinnedField === fieldName ? null : fieldName;
  highlightField(state.pinnedField);
}

function highlightField(fieldName) {
  state.activeField = fieldName;
  document.querySelectorAll('#bbox-overlay .bbox-rect').forEach((el) => {
    const isAct = Boolean(fieldName) && el.dataset.field === fieldName;
    const isPin = Boolean(state.pinnedField) && el.dataset.field === state.pinnedField;
    el.classList.toggle('bbox-active', isAct);
    el.classList.toggle('bbox-pinned', isPin);
  });
  document.querySelectorAll('#bbox-legend button[data-field]').forEach((el) => {
    const isPin = Boolean(state.pinnedField) && el.dataset.field === state.pinnedField;
    el.classList.toggle('bbox-chip-pinned', isPin);
  });
  let firstMatch = null;
  document.querySelectorAll('#checks-list [data-linked-field]').forEach((el) => {
    const matched = Boolean(fieldName) && el.dataset.linkedField === fieldName;
    el.classList.toggle('ring-2', matched);
    el.classList.toggle('ring-indigo-400', matched);
    if (matched && !firstMatch) firstMatch = el;
  });
  if (firstMatch && state.activeInspectorSubtab === 'proof') {
    firstMatch.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }
}

function updateCrossCheckButton(audit) {
  const ccBtn = document.getElementById('btn-crosscheck-recon');
  if (!ccBtn) return;
  if (!audit || !audit.extraction || !audit.extraction.is_tax_invoice || (audit.verification.compliance_codes || []).includes('INVALID_TAX_DOCUMENT')) {
    ccBtn.classList.add('hidden');
    return;
  }
  ccBtn.classList.remove('hidden');
  const match = findReconMatchForAudit(audit);
  if (match) {
    const shortBucket = {
      BUCKET_1_EXACT: 'B1 Exact',
      BUCKET_2_NORMALIZED: 'B2 Norm',
      BUCKET_3_MISSING_IN_2B: 'Missing 2B',
      BUCKET_4_COMPLIANCE: 'B4 Review',
      RCM_EXCLUDED: 'RCM 4(A)(3)',
    }[match.bucket] || match.bucket;
    ccBtn.disabled = false;
    ccBtn.textContent = `2B: ${shortBucket} ↗`;
    ccBtn.title = 'Jump to matching row in GSTR-2B Reconciliation';
  } else if (audit.verification.decision === 'BLOCK') {
    ccBtn.disabled = true;
    ccBtn.textContent = 'Quarantined from PR';
    ccBtn.title = 'Blocked at intake — quarantined from Purchase Register sync until resolved';
  } else {
    ccBtn.disabled = false;
    ccBtn.textContent = 'Sync to 2B Recon ↗';
    ccBtn.title = 'Append this audited invoice into the Purchase Register and run GSTR-2B reconciliation';
  }
}

async function crossCheckActiveInvoiceInRecon() {
  const audit = state.activeAudit;
  if (!audit) return;
  let match = findReconMatchForAudit(audit);
  if (!match) {
    await syncAuditsToRecon();
    match = findReconMatchForAudit(audit);
  }
  state.reconFilter = 'ALL';
  switchTab('recon');
  if (state.recon) renderReconciliation(state.recon);
  if (match) {
    const invKey = normInvKeyClient(match.pr_invoice_no || match.gstr2b_invoice_no || '');
    const rowEl = document.querySelector(`#recon-tbody tr[data-inv-key="${CSS.escape(invKey)}"]`);
    if (rowEl) {
      document.querySelectorAll('#recon-tbody tr.recon-row-highlight').forEach((el) => el.classList.remove('recon-row-highlight'));
      rowEl.classList.add('recon-row-highlight');
      rowEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }
}

async function syncAuditsToRecon() {
  const syncBtn = document.getElementById('btn-sync-tab1-recon');
  const ccBtn = document.getElementById('btn-crosscheck-recon');
  const origSyncTxt = syncBtn ? syncBtn.textContent : '';
  if (syncBtn) {
    syncBtn.disabled = true;
    syncBtn.textContent = 'Syncing…';
  }
  if (ccBtn) ccBtn.disabled = true;
  setStatus('Syncing audited Tab 1 invoices into GSTR-2B reconciliation…', 0);
  try {
    const res = await apiFetch('/api/reconcile/sync-audits', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    closeAgentStream('recon', { silent: true });
    state.recon = data.reconciliation;
    state.reconFilter = 'ALL';
    state.savedResolutions.reconciliation = null;
    resetAgentUI('recon');
    renderKPIs(data.kpis);
    renderReconciliation(state.recon);
    if (state.activeAudit) updateCrossCheckButton(state.activeAudit);
    const added = Number(data.synced_added || 0);
    const quarantined = Number(data.quarantined_blocked || 0);
    const qNote = quarantined > 0 ? ` · ${quarantined} BLOCK invoice(s) quarantined at intake.` : '';
    setStatus(
      added > 0
        ? `Synced ${added} eligible/RCM invoice(s) into Purchase Register & reconciled${qNote}`
        : `No new eligible Tab 1 invoices to sync${qNote}`
    );
  } catch (err) {
    setStatus(`Sync error: ${err.message}`);
    showToast(err.message, 'error', 'Could not sync Tab 1 audits');
  } finally {
    if (syncBtn) {
      syncBtn.disabled = false;
      syncBtn.textContent = origSyncTxt || 'Sync Tab 1 Audits';
    }
    if (state.activeAudit) updateCrossCheckButton(state.activeAudit);
  }
}

function inspectReconRowInTab1(invKey, gstin) {
  const row = (state.recon && state.recon.rows || []).find((x) => {
    const rk = normInvKeyClient(x.pr_invoice_no || x.gstr2b_invoice_no || '');
    return rk === invKey && (x.supplier_gstin || 'UNREGISTERED').toUpperCase() === gstin;
  });
  if (!row) return;
  const hit = findAuditForReconRow(row);
  if (hit) {
    switchTab('audit');
    renderInvoiceAudit(hit);
  }
}

function updateWhatIfBanner() {
  const banner = document.getElementById('whatif-preview-banner');
  const txt = document.getElementById('whatif-preview-text');
  const pv = state.previewState;
  const active = Boolean(pv && state.activeAudit && pv.auditId === state.activeAudit.audit_id);
  if (banner) banner.classList.toggle('hidden', !active);
  if (txt && active) {
    txt.textContent = `What-If Preview on ${pv.date} (Not Saved to DB) — CA Audit Pack & Resolution Agent use the saved record.`;
  }
  document.querySelectorAll('#bitemporal-bar .bt-btn[data-bt-date]').forEach((btn) => {
    btn.classList.toggle('bt-btn-active', active && btn.dataset.btDate === pv.date);
  });
}

function resetWhatIfPreview() {
  if (!state.activeAudit) return;
  const fn = state.activeAudit.filename;
  const aid = state.activeAudit.audit_id;
  const saved =
    state.auditByFile[fn] ||
    (state.uploadedAudits || []).find((a) => a.audit_id === aid || a.filename === fn);
  state.previewState = null;
  if (saved) {
    renderInvoiceAudit(saved, { isPreview: false, preserveAgent: true });
    setStatus('Restored saved audit state.');
  } else {
    updateWhatIfBanner();
  }
}

function renderInvoiceAudit(audit, opts = {}) {
  const { isPreview = false, previewDate = null, preserveAgent = false } = opts;
  hideOptimisticDocPreview();
  const prevAuditId = state.activeAudit ? state.activeAudit.audit_id : null;
  const switchingInvoice = prevAuditId !== audit.audit_id;
  if (switchingInvoice && state.activeStreams.agent && state.activeStreamTargets.agent !== audit.audit_id) {
    closeAgentStream('agent', { silent: true });
  }
  state.activeAudit = audit;
  state.previewState = isPreview
    ? { auditId: audit.audit_id, filename: audit.filename, date: previewDate || (audit.verification && audit.verification.effective_eval_date) || '' }
    : null;
  updateDemoCards();

  document.getElementById('inspector-empty').classList.add('hidden');
  document.getElementById('inspector-content').classList.remove('hidden');
  const rightEmpty = document.getElementById('right-inspector-empty');
  const rightActive = document.getElementById('right-inspector-active');
  if (rightEmpty) rightEmpty.classList.add('hidden');
  if (rightActive) rightActive.classList.remove('hidden');
  const agentStreamingHere = Boolean(state.activeStreams.agent && state.activeStreamTargets.agent === audit.audit_id);
  const invBtn = document.getElementById('btn-investigate-invoice');
  if (invBtn) invBtn.disabled = agentStreamingHere;
  if (!preserveAgent && !agentStreamingHere) {
    switchInspectorSubtab('proof');
  }
  updateWhatIfBanner();

  const v = audit.verification;
  const ex = audit.extraction;

  const decEl = document.getElementById('badge-decision');
  decEl.textContent = v.decision;
  decEl.className = 'px-2.5 py-1 rounded-full text-xs font-bold ' + decisionStyle(v.decision);

  const tierEl = document.getElementById('badge-tier');
  tierEl.textContent = v.escalated_from
    ? `${v.router_tier} (from ${v.escalated_from})`
    : v.router_tier;
  const polBadge = document.getElementById('badge-policy-ver');
  if (polBadge) {
    polBadge.textContent = `Policy ${v.policy_version_id || audit.policy_version_id || 'v1.0'}`;
  }
  const hashBadge = document.getElementById('badge-audit-hash');
  if (hashBadge) {
    const recHash = audit.record_sha256 || '';
    if (recHash) {
      hashBadge.classList.remove('hidden');
      hashBadge.textContent = `SHA-256 · ${recHash.slice(0, 10)}…`;
      hashBadge.title = `Record SHA-256: ${recHash}\nPolicy SHA-256: ${audit.policy_sha256 || '—'}\nRole: ${audit.approver_name || 'Partner CA'} (${audit.actor_role || 'partner_ca'})`;
    } else {
      hashBadge.classList.add('hidden');
    }
  }

  document.getElementById('tel-model').textContent = audit.model_used;
  document.getElementById('tel-latency').textContent = `${audit.latency_ms} ms`;
  document.getElementById('tel-tokens').textContent = `${Number(audit.tokens_used || 0).toLocaleString('en-IN')} tok`;
  document.getElementById('custom-eval-date').value = v.effective_eval_date || ex.invoice_date || '';

  // Auto-suggest best artifact type
  const sel = document.getElementById('artifact-type-select');
  if (v.compliance_codes.some((c) => c.startsWith('RCM'))) sel.value = 'rcm_checklist';
  else if (v.compliance_codes.length > 0) sel.value = 'vendor_email';
  else sel.value = 'auto';

  const displayFilename = audit.is_demo ? audit.filename : cleanUploadDisplayName(audit.filename);
  document.getElementById('invoice-title').textContent = ex.invoice_no ? `${displayFilename} · ${ex.invoice_no}` : displayFilename;
  const img = document.getElementById('invoice-img');
  const pdfFrame = document.getElementById('invoice-pdf');
  const overlay = document.getElementById('bbox-overlay');
  const legend = document.getElementById('bbox-legend');
  const docStage = document.getElementById('doc-stage');
  const isPdf = String(audit.image_url || '').toLowerCase().endsWith('.pdf');
  if (docStage) docStage.classList.toggle('is-pdf', isPdf);
  if (isPdf) {
    img.classList.add('hidden');
    overlay.classList.add('hidden');
    overlay.innerHTML = '';
    pdfFrame.classList.remove('hidden');
    pdfFrame.src = audit.image_url;
    legend.innerHTML = '<span class="text-[11px] text-slate-500">PDF document preview (2D bounding-box overlay applies to raster images).</span>';
  } else {
    pdfFrame.classList.add('hidden');
    pdfFrame.src = '';
    img.classList.remove('hidden');
    overlay.classList.remove('hidden');
    img.src = audit.image_url;
    renderBoundingBoxes(audit);
  }

  // Rupee summary
  document.getElementById('rupee-summary').textContent =
    (v.compliance_codes || []).includes('INVALID_TAX_DOCUMENT')
      ? 'Invalid Document — Not a Tax Invoice'
      : v.decision === 'PASS'
        ? `Eligible ITC: ${fmtINR(v.itc_eligible)}`
        : v.rcm_cash_liability > 0
          ? `RCM Cash Due: ${fmtINR(v.rcm_cash_liability)} (by ${v.rcm_self_invoice_deadline})`
          : `ITC at Risk: ${fmtINR(v.itc_at_risk)}`;
  updateCrossCheckButton(audit);

  // Checks list
  const checksEl = document.getElementById('checks-list');
  checksEl.innerHTML = '';
  (v.checks || []).forEach((c) => {
    const colorMap = {
      PASS: 'border-emerald-200 bg-emerald-50/60',
      WARN: 'border-amber-300 bg-amber-50/80',
      FAIL: 'border-rose-300 bg-rose-50/80',
      INFO: 'border-slate-200 bg-slate-50',
    };
    const pillMap = {
      PASS: 'bg-emerald-600 text-white',
      WARN: 'bg-amber-500 text-white',
      FAIL: 'bg-rose-600 text-white',
      INFO: 'bg-slate-500 text-white',
    };
    const card = document.createElement('div');
    card.className = `rounded-lg border p-2.5 transition ${colorMap[c.status] || colorMap.INFO}`;
    if (c.linked_field) {
      card.dataset.linkedField = c.linked_field;
      card.style.cursor = 'pointer';
      card.addEventListener('mouseenter', () => highlightField(c.linked_field));
      card.addEventListener('mouseleave', () => highlightField(state.pinnedField));
      card.addEventListener('click', () => togglePinField(c.linked_field));
    }
    card.innerHTML = `
      <div class="flex items-start justify-between gap-2">
        <div class="text-xs font-bold text-slate-900">${escapeHtml(c.title)}</div>
        <span class="px-1.5 py-0.5 rounded text-[10px] font-bold shrink-0 ${pillMap[c.status] || pillMap.INFO}">${escapeHtml(c.code || c.status)}</span>
      </div>
      <div class="text-[11px] text-slate-700 mt-1 leading-snug">${escapeHtml(c.summary)}</div>
    `;
    checksEl.appendChild(card);
  });

  // Key extracted fields grid
  const fields = [
    ['Supplier', ex.supplier_name || '—'],
    ['Supplier GSTIN', ex.supplier_gstin || ex.supplier_gstin_raw || 'UNREGISTERED'],
    ['Invoice No', ex.invoice_no || '—'],
    ['Invoice Date', ex.invoice_date || '—'],
    ['HSN / SAC', ex.hsn_code || '—'],
    ['GST Rate', `${ex.gst_rate}%`],
    ['Taxable Value', fmtINR(ex.taxable_value)],
    ['Taxes (C/S/I)', `${fmtINR(ex.cgst)} / ${fmtINR(ex.sgst)} / ${fmtINR(ex.igst)}`],
    ['Grand Total (Printed)', fmtINR(ex.total_value)],
    ['Expected Valid GSTIN', v.expected_valid_supplier_gstin || 'Matches / N/A'],
  ];
  if (ex.supplier_pan) fields.push(['Supplier PAN', ex.supplier_pan]);
  if (ex.supplier_email) fields.push(['Vendor Email (DPDP)', ex.supplier_email]);
  if (ex.supplier_phone) fields.push(['Vendor Phone (DPDP)', ex.supplier_phone]);
  if (ex.upi_id) fields.push(['UPI ID (DPDP)', ex.upi_id]);
  if (ex.bank_account || ex.bank_ifsc) {
    fields.push(['Bank / IFSC (DPDP)', `${ex.bank_account || '—'} · ${ex.bank_ifsc || '—'}`]);
  }
  document.getElementById('fields-grid').innerHTML = fields
    .map(
      ([k, val]) => `
      <div class="kv-ledger-row">
        <span class="kv-ledger-key">${escapeHtml(k)}</span>
        <span class="kv-ledger-val">${escapeHtml(val)}</span>
      </div>`
    )
    .join('');

  const idleSummary = document.getElementById('agent-idle-summary');
  if (idleSummary) {
    idleSummary.textContent = v.decision === 'PASS'
      ? `Invoice ${ex.invoice_no || audit.filename} passed all deterministic checks. Run Investigation Agent only if you need a formal compliance memo or external citation pack.`
      : `Invoice ${ex.invoice_no || audit.filename} is flagged ${v.decision} (${(v.compliance_codes || []).join(', ') || 'review required'}). Click Investigate & Resolve to run DPDP-shielded tool calls and draft a filing-ready deliverable.`;
  }

  // Restore saved resolution for this invoice (skip if same invoice is actively streaming or preserving)
  if (!preserveAgent && !agentStreamingHere) {
    const invKey = `invoice:${audit.audit_id}`;
    if (Object.prototype.hasOwnProperty.call(state.savedResolutions, invKey)) {
      restoreAgentResolution('agent', state.savedResolutions[invKey]);
    } else {
      resetAgentUI('agent');
      apiFetch(`/api/agent/resolutions/invoice/${encodeURIComponent(audit.audit_id)}`)
        .then((r) => (r.ok ? r.json() : []))
        .then((list) => {
          const latest = Array.isArray(list) && list.length ? list[0] : null;
          state.savedResolutions[invKey] = latest;
          const stillActive = state.activeAudit && state.activeAudit.audit_id === audit.audit_id;
          const streamingNow = Boolean(state.activeStreams.agent && state.activeStreamTargets.agent === audit.audit_id);
          if (latest && stillActive && !streamingNow) {
            restoreAgentResolution('agent', latest);
          }
        })
        .catch(() => {});
    }
  }
}

async function reEvaluateDate(isoDate) {
  if (!state.activeAudit) return;
  const targetAuditId = state.activeAudit.audit_id;
  const btBtns = Array.from(document.querySelectorAll('#bitemporal-bar .bt-btn'));
  const applyBtn = document.getElementById('btn-apply-custom-date');
  btBtns.forEach((b) => { b.disabled = true; });
  if (applyBtn) applyBtn.disabled = true;
  setStatus(`Previewing deterministic rules on ${isoDate}…`, 0);
  try {
    const res = await apiFetch(`/api/invoices/${encodeURIComponent(targetAuditId)}/re-evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ effective_date: isoDate }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    if (!state.activeAudit || state.activeAudit.audit_id !== targetAuditId) return;
    renderKPIs(data.kpis);
    renderInvoiceAudit(data.audit, { isPreview: true, previewDate: isoDate, preserveAgent: true });
    setStatus(`What-if preview on ${isoDate}: ${data.audit.verification.decision} (not saved · 0 LLM tokens).`);
  } catch (err) {
    setStatus(`Preview failed: ${err.message}`);
    showToast(err.message, 'error', `Date preview failed (${isoDate})`);
  } finally {
    btBtns.forEach((b) => { b.disabled = false; });
    if (applyBtn) applyBtn.disabled = false;
  }
}

function reEvaluateCustomDate() {
  const val = document.getElementById('custom-eval-date').value;
  if (val) reEvaluateDate(val);
}

// ---------------------------------------------------------------------------
// Live SSE Streaming Investigation Agent
// ---------------------------------------------------------------------------

function resetAgentUI(prefix) {
  const traceWrap = document.getElementById(`${prefix}-trace-container`);
  const steps = document.getElementById(`${prefix}-trace-steps`);
  const citsWrap = document.getElementById(`${prefix}-citations`);
  const citsList = document.getElementById(`${prefix}-citations-list`);
  const outWrap = document.getElementById(`${prefix}-output-wrap`);
  const outMd = document.getElementById(`${prefix}-output-md`);
  const dpdpBar = document.getElementById(`${prefix}-dpdp-bar`);
  const dpdpPre = document.getElementById(`${prefix}-redacted-pre`);
  const dpdpDet = document.getElementById(`${prefix}-redacted-details`);
  const staleBanner = document.getElementById(`${prefix}-stale-banner`);
  if (traceWrap) traceWrap.classList.add('hidden');
  if (steps) steps.innerHTML = '';
  if (citsWrap) citsWrap.classList.add('hidden');
  if (citsList) citsList.innerHTML = '';
  if (outWrap) outWrap.classList.add('hidden');
  if (outMd) outMd.innerHTML = '';
  if (dpdpBar) dpdpBar.classList.add('hidden');
  if (dpdpPre) dpdpPre.textContent = '';
  if (dpdpDet) dpdpDet.open = false;
  if (staleBanner) {
    staleBanner.classList.add('hidden');
    staleBanner.textContent = '';
  }
  const idleEl = document.getElementById(`${prefix}-agent-idle`) || (prefix === 'agent' ? document.getElementById('agent-idle-empty') : null);
  if (idleEl) idleEl.classList.remove('hidden');
  if (prefix === 'agent') updateAgentSubtabIndicator('none');
  state.workProducts[prefix] = '';
}

function restoreAgentResolution(prefix, res) {
  resetAgentUI(prefix);
  if (!res || !res.markdown_output) return;
  const idleEl = document.getElementById(`${prefix}-agent-idle`) || (prefix === 'agent' ? document.getElementById('agent-idle-empty') : null);
  if (idleEl) idleEl.classList.add('hidden');
  if (prefix === 'agent') updateAgentSubtabIndicator('ready');

  const traceWrap = document.getElementById(`${prefix}-trace-container`);
  const statusLbl = document.getElementById(`${prefix}-status-label`);
  const liveDot = document.getElementById(`${prefix}-live-dot`);
  const modelMetaEl = document.getElementById(`${prefix}-model-meta`);
  const tokensMetaEl = document.getElementById(`${prefix}-tokens-meta`);
  const citsWrap = document.getElementById(`${prefix}-citations`);
  const citsList = document.getElementById(`${prefix}-citations-list`);
  const outWrap = document.getElementById(`${prefix}-output-wrap`);
  const outMd = document.getElementById(`${prefix}-output-md`);
  const staleBanner = document.getElementById(`${prefix}-stale-banner`);

  if (traceWrap) traceWrap.classList.remove('hidden');
  if (liveDot) {
    liveDot.classList.remove('live-dot', 'bg-indigo-500', 'bg-rose-500');
    liveDot.classList.add('bg-emerald-500');
  }
  if (statusLbl) {
    statusLbl.classList.remove('text-indigo-700', 'text-rose-700');
    statusLbl.classList.add('text-emerald-700');
    statusLbl.textContent = 'Saved draft';
  }
  if (modelMetaEl) modelMetaEl.textContent = res.model_used || window.__INITIAL_STATE__.agentModel || 'gemini-4-neon';
  if (tokensMetaEl) tokensMetaEl.textContent = `${Number(res.tokens_used || 0).toLocaleString('en-IN')} tok`;

  const dpdpBar = document.getElementById(`${prefix}-dpdp-bar`);
  const dpdpPill = document.getElementById(`${prefix}-dpdp-pill`);
  const dpdpDet = document.getElementById(`${prefix}-redacted-details`);
  const dpdpPre = document.getElementById(`${prefix}-redacted-pre`);
  if (dpdpBar && dpdpPill) {
    dpdpBar.classList.remove('hidden');
    const dpdpEnabled = res.dpdp_shield_enabled !== false;
    if (dpdpEnabled) {
      dpdpBar.classList.remove('dpdp-off');
      dpdpPill.className = 'text-[10px] font-mono font-semibold text-[#0E9F6E]';
      const cnt = Number(res.pii_masked_count ?? res.masked_count ?? 0);
      dpdpPill.textContent = `DPDP Shield · ${cnt} PII field${cnt === 1 ? '' : 's'} masked · asia-south1`;
      if (dpdpDet) dpdpDet.classList.remove('hidden');
      if (dpdpPre) {
        dpdpPre.textContent = res.redacted_payload_preview || res.redacted_payload || '(No PII fields encountered)';
      }
    } else {
      dpdpBar.classList.add('dpdp-off');
      dpdpPill.className = 'text-[10px] font-mono font-semibold text-[#B54708]';
      dpdpPill.textContent = 'DPDP Shield · OFF · asia-south1';
      if (dpdpDet) dpdpDet.classList.add('hidden');
      if (dpdpPre) dpdpPre.textContent = '';
    }
  }

  if (citsWrap && citsList && Array.isArray(res.search_citations) && res.search_citations.length) {
    const validCits = res.search_citations.filter((c) => c && isSafeHttpUrl(c.url));
    if (validCits.length) {
      citsWrap.classList.remove('hidden');
      citsList.innerHTML = validCits.map((c) => {
        const safeUrl = c.url.trim();
        return `
      <a href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer" class="px-2 py-0.5 rounded-full bg-sky-50 border border-sky-200 text-sky-800 hover:bg-sky-100 text-[10px] font-medium truncate max-w-[240px]">${escapeHtml(c.title || safeUrl)}</a>
    `;
      }).join('');
    }
  }

  state.workProducts[prefix] = res.markdown_output;
  if (outWrap) outWrap.classList.remove('hidden');
  if (outMd) outMd.innerHTML = renderMd(res.markdown_output);

  if (staleBanner) {
    const resVer = res.policy_version_id || 'v1.0';
    const activeVer = getCurrentActivePolicyVersion();
    if (resVer !== activeVer) {
      staleBanner.textContent = `Generated under Policy ${resVer} — click Investigate to refresh for ${activeVer}`;
      staleBanner.classList.remove('hidden');
    } else {
      staleBanner.classList.add('hidden');
      staleBanner.textContent = '';
    }
  }
}

function setStreamBusy(prefix, busy) {
  if (prefix === 'agent') {
    const btn = document.getElementById('btn-investigate-invoice');
    if (btn) {
      btn.disabled = busy || !state.activeAudit;
      btn.textContent = busy ? 'Investigating…' : 'Investigate & Resolve';
    }
  } else if (prefix === 'recon') {
    const topBtn = document.getElementById('btn-draft-drc01c');
    const drawerBtn = document.getElementById('btn-draft-drc01c-drawer');
    if (topBtn) {
      topBtn.disabled = busy || !state.recon;
      topBtn.textContent = busy ? 'Drafting DRC-01C…' : 'Draft DRC-01C Part B Reply';
    }
    if (drawerBtn) {
      drawerBtn.disabled = busy || !state.recon;
      drawerBtn.textContent = busy ? 'Drafting DRC-01C…' : 'Draft DRC-01C Part B Reply';
    }
  }
}

function closeAgentStream(prefix, { silent = false } = {}) {
  const existing = state.activeStreams[prefix];
  if (existing) {
    existing.__closedCleanly = true;
    try {
      existing.close();
    } catch (_) {}
    state.activeStreams[prefix] = null;
    state.activeStreamTargets[prefix] = null;
  }
  setStreamBusy(prefix, false);
  if (!silent) {
    const liveDot = document.getElementById(`${prefix}-live-dot`);
    const statusLbl = document.getElementById(`${prefix}-status-label`);
    if (liveDot) liveDot.classList.remove('live-dot');
    if (statusLbl && statusLbl.textContent !== 'Completed' && statusLbl.textContent !== 'Saved draft') {
      statusLbl.textContent = 'Cancelled';
    }
    if (prefix === 'agent') updateAgentSubtabIndicator('none');
  }
}

function safeParseSseJson(e) {
  if (!e || typeof e.data !== 'string') return null;
  try {
    return JSON.parse(e.data);
  } catch (_) {
    return null;
  }
}

function startAgentStream({ prefix, targetType, targetId, artifactType }) {
  closeAgentStream(prefix, { silent: true });
  resetAgentUI(prefix);
  const idleEl = document.getElementById(`${prefix}-agent-idle`) || (prefix === 'agent' ? document.getElementById('agent-idle-empty') : null);
  if (idleEl) idleEl.classList.add('hidden');
  if (prefix === 'agent') updateAgentSubtabIndicator('streaming');
  setStreamBusy(prefix, true);

  const traceWrap = document.getElementById(`${prefix}-trace-container`);
  const steps = document.getElementById(`${prefix}-trace-steps`);
  const statusLbl = document.getElementById(`${prefix}-status-label`);
  const liveDot = document.getElementById(`${prefix}-live-dot`);
  const citsWrap = document.getElementById(`${prefix}-citations`);
  const citsList = document.getElementById(`${prefix}-citations-list`);
  const outWrap = document.getElementById(`${prefix}-output-wrap`);
  const outMd = document.getElementById(`${prefix}-output-md`);

  traceWrap.classList.remove('hidden');
  liveDot.classList.remove('bg-emerald-500', 'bg-rose-500');
  liveDot.classList.add(prefix === 'recon' ? 'bg-rose-500' : 'bg-indigo-500', 'live-dot');
  statusLbl.classList.remove('text-emerald-700');
  statusLbl.classList.add(prefix === 'recon' ? 'text-rose-700' : 'text-indigo-700');
  statusLbl.textContent = 'Connecting…';
  statusLbl.title = 'Connecting…';

  let activeThoughtEl = null;
  let answerBuf = '';
  let isCompleted = false;

  const modelMetaEl = document.getElementById(`${prefix}-model-meta`);
  const tokensMetaEl = document.getElementById(`${prefix}-tokens-meta`);
  if (modelMetaEl) modelMetaEl.textContent = window.__INITIAL_STATE__.agentModel || 'gemini-4-neon';
  if (tokensMetaEl) tokensMetaEl.textContent = 'Streaming…';

  const qs = new URLSearchParams({
    target_type: targetType,
    target_id: targetId,
    artifact_type: artifactType,
    dpdp_shield: state.dpdpShield ? 'true' : 'false',
  });
  const es = new EventSource(`/api/agent/investigate/stream?${qs.toString()}`);
  es.__closedCleanly = false;
  state.activeStreams[prefix] = es;
  state.activeStreamTargets[prefix] = targetId;

  function isCurrentStream() {
    if (state.activeStreams[prefix] !== es) return false;
    if (targetType === 'invoice') {
      return Boolean(state.activeAudit && state.activeAudit.audit_id === targetId);
    }
    return Boolean(state.recon && state.recon.run_id === targetId);
  }

  es.addEventListener('dpdp_shield', (e) => {
    if (!isCurrentStream()) return;
    const d = safeParseSseJson(e);
    if (!d) return;
    const bar = document.getElementById(`${prefix}-dpdp-bar`);
    const pill = document.getElementById(`${prefix}-dpdp-pill`);
    const det = document.getElementById(`${prefix}-redacted-details`);
    const pre = document.getElementById(`${prefix}-redacted-pre`);
    if (!bar || !pill) return;
    bar.classList.remove('hidden');
    if (d.enabled) {
      bar.classList.remove('dpdp-off');
      pill.className = 'text-[10px] font-mono font-semibold text-[#0E9F6E]';
      const cnt = Number(d.masked_count || 0);
      pill.textContent = `DPDP Shield · ${cnt} PII field${cnt === 1 ? '' : 's'} masked · ${d.region || 'asia-south1'}`;
      if (det) det.classList.remove('hidden');
      if (pre) pre.textContent = d.redacted_payload || '(No PII fields encountered yet)';
    } else {
      bar.classList.add('dpdp-off');
      pill.className = 'text-[10px] font-mono font-semibold text-[#B54708]';
      pill.textContent = `DPDP Shield · OFF · ${d.region || 'asia-south1'}`;
      if (det) det.classList.add('hidden');
    }
  });

  es.addEventListener('status', (e) => {
    if (!isCurrentStream()) return;
    const d = safeParseSseJson(e);
    if (!d) return;
    if (d.model && modelMetaEl) modelMetaEl.textContent = d.model;
    const rawMsg = d.message || 'Reasoning…';
    const cleanMsg = rawMsg.replace(/\b(gemini-[a-z0-9.-]+)\s*/gi, '').replace(/\s{2,}/g, ' ').trim() || 'Reasoning…';
    statusLbl.textContent = cleanMsg;
    statusLbl.title = rawMsg;
  });

  es.addEventListener('thought', (e) => {
    if (!isCurrentStream()) return;
    const d = safeParseSseJson(e);
    if (!d) return;
    if (!activeThoughtEl) {
      const box = document.createElement('div');
      box.className = 'rounded-lg border border-indigo-200 bg-indigo-50/70 p-2.5 text-[11px] text-indigo-950';
      box.innerHTML = `<div class="font-bold text-[10px] uppercase tracking-wider text-indigo-700 mb-1">Thinking Trace</div><div class="thought-body prose-finaudit leading-snug"></div>`;
      steps.appendChild(box);
      activeThoughtEl = box.querySelector('.thought-body');
      activeThoughtEl.dataset.raw = '';
    }
    const rawThought = (activeThoughtEl.dataset.raw || '') + (d.text || '');
    activeThoughtEl.dataset.raw = rawThought;
    activeThoughtEl.innerHTML = renderMd(rawThought);
    steps.scrollTop = steps.scrollHeight;
  });

  es.addEventListener('tool_call', (e) => {
    if (!isCurrentStream()) return;
    const d = safeParseSseJson(e);
    if (!d) return;
    activeThoughtEl = null;
    const box = document.createElement('div');
    box.className = 'rounded-lg border border-slate-300 bg-slate-900 text-slate-100 p-2 text-[11px] font-mono';
    box.innerHTML = `<div class="text-emerald-400 font-bold text-[10px]">TOOL CALL → ${escapeHtml(d.name)}()</div><div class="text-slate-300 break-all mt-0.5">${escapeHtml(JSON.stringify(d.arguments))}</div>`;
    steps.appendChild(box);
    steps.scrollTop = steps.scrollHeight;
  });

  es.addEventListener('tool_result', (e) => {
    if (!isCurrentStream()) return;
    const d = safeParseSseJson(e);
    if (!d) return;
    const box = document.createElement('div');
    box.className = 'rounded-lg border border-emerald-200 bg-emerald-50/70 p-2 text-[10px] font-mono text-emerald-950';
    const preview = JSON.stringify(d.result).slice(0, 260);
    box.innerHTML = `<div class="font-bold text-emerald-700">✓ ${escapeHtml(d.name)} verified output</div><div class="mt-0.5 break-all text-emerald-900/90">${escapeHtml(preview)}${preview.length >= 260 ? '…' : ''}</div>`;
    steps.appendChild(box);
    steps.scrollTop = steps.scrollHeight;
  });

  es.addEventListener('search', (e) => {
    if (!isCurrentStream()) return;
    const d = safeParseSseJson(e);
    if (!d) return;
    activeThoughtEl = null;
    if (d.queries && d.queries.length) {
      const box = document.createElement('div');
      box.className = 'rounded-lg border border-sky-200 bg-sky-50/80 p-2 text-[11px] text-sky-950';
      box.innerHTML = `<div class="font-bold text-[10px] uppercase tracking-wider text-sky-700">Google Search Grounding</div><div class="mt-0.5">${d.queries.map((q) => escapeHtml(q)).join(' · ')}</div>`;
      steps.appendChild(box);
      steps.scrollTop = steps.scrollHeight;
    }
    if (d.results && d.results.length) {
      d.results.forEach((c) => {
        if (!c || !isSafeHttpUrl(c.url)) return;
        const safeUrl = c.url.trim();
        citsWrap.classList.remove('hidden');
        const a = document.createElement('a');
        a.href = safeUrl;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.className = 'px-2 py-0.5 rounded-full bg-sky-50 border border-sky-200 text-sky-800 hover:bg-sky-100 text-[10px] font-medium truncate max-w-[240px]';
        a.textContent = c.title || safeUrl;
        citsList.appendChild(a);
      });
    }
  });

  es.addEventListener('answer_delta', (e) => {
    if (!isCurrentStream()) return;
    const d = safeParseSseJson(e);
    if (!d) return;
    answerBuf += d.text || '';
    state.workProducts[prefix] = answerBuf;
    outWrap.classList.remove('hidden');
    outMd.innerHTML = renderMd(answerBuf);
  });

  es.addEventListener('complete', (e) => {
    isCompleted = true;
    es.__closedCleanly = true;
    es.close();
    const d = safeParseSseJson(e) || {};
    const resKey = targetType === 'invoice' ? `invoice:${targetId}` : 'reconciliation';
    if (d.markdown_output) {
      state.savedResolutions[resKey] = d;
    }
    if (state.activeStreams[prefix] === es) {
      state.activeStreams[prefix] = null;
      state.activeStreamTargets[prefix] = null;
      setStreamBusy(prefix, false);
    }
    if (targetType === 'invoice' && (!state.activeAudit || state.activeAudit.audit_id !== targetId)) {
      apiFetch('/api/kpis').then((r) => (r.ok ? r.json() : null)).then((k) => { if (k) renderKPIs(k); }).catch(() => {});
      return;
    }
    if (targetType === 'reconciliation' && (!state.recon || state.recon.run_id !== targetId)) {
      apiFetch('/api/kpis').then((r) => (r.ok ? r.json() : null)).then((k) => { if (k) renderKPIs(k); }).catch(() => {});
      return;
    }
    liveDot.classList.remove('live-dot', 'bg-indigo-500', 'bg-rose-500');
    liveDot.classList.add('bg-emerald-500');
    statusLbl.classList.remove('text-indigo-700', 'text-rose-700');
    statusLbl.classList.add('text-emerald-700');
    statusLbl.textContent = 'Completed';
    if (modelMetaEl && d.model_used) modelMetaEl.textContent = d.model_used;
    if (tokensMetaEl) tokensMetaEl.textContent = `${Number(d.tokens_used || 0).toLocaleString('en-IN')} tok`;
    if (d.markdown_output) {
      state.workProducts[prefix] = d.markdown_output;
      outWrap.classList.remove('hidden');
      outMd.innerHTML = renderMd(d.markdown_output);
    }
    if (Array.isArray(d.search_citations) && d.search_citations.length) {
      const validFinalCits = d.search_citations.filter((c) => c && isSafeHttpUrl(c.url));
      if (validFinalCits.length) {
        if (citsList && citsList.children.length === 0) {
          validFinalCits.forEach((c) => {
            const safeUrl = c.url.trim();
            const a = document.createElement('a');
            a.href = safeUrl;
            a.target = '_blank';
            a.rel = 'noopener noreferrer';
            a.className = 'px-2 py-0.5 rounded-full bg-sky-50 border border-sky-200 text-sky-800 hover:bg-sky-100 text-[10px] font-medium truncate max-w-[240px]';
            a.textContent = c.title || safeUrl;
            citsList.appendChild(a);
          });
        }
        citsWrap.classList.remove('hidden');
      }
    }
    const staleBanner = document.getElementById(`${prefix}-stale-banner`);
    if (staleBanner) {
      staleBanner.classList.add('hidden');
      staleBanner.textContent = '';
    }
    if (prefix === 'agent') updateAgentSubtabIndicator('ready');
    apiFetch('/api/kpis').then((r) => (r.ok ? r.json() : null)).then((k) => { if (k) renderKPIs(k); }).catch(() => {});
  });

  es.addEventListener('error', (e) => {
    if (isCompleted || es.__closedCleanly) return;
    es.__closedCleanly = true;
    es.close();
    const stillCurrent = isCurrentStream();
    if (state.activeStreams[prefix] === es) {
      state.activeStreams[prefix] = null;
      state.activeStreamTargets[prefix] = null;
      setStreamBusy(prefix, false);
    }
    if (!stillCurrent) return;
    liveDot.classList.remove('live-dot', 'bg-indigo-500', 'bg-emerald-500');
    liveDot.classList.add('bg-rose-500');
    let msg = 'Stream interrupted (check GEMINI_API_KEY and server logs).';
    const d = safeParseSseJson(e);
    if (d && d.message) msg = d.message;
    statusLbl.textContent = 'Error';
    const box = document.createElement('div');
    box.className = 'rounded-lg border border-rose-300 bg-rose-50 p-2 text-[11px] text-rose-800';
    box.textContent = msg;
    steps.appendChild(box);
    if (prefix === 'agent') updateAgentSubtabIndicator('error');
  });
}

function investigateActiveInvoice() {
  if (!state.activeAudit || state.activeStreams.agent) return;
  switchInspectorSubtab('agent');
  const artifactType = document.getElementById('artifact-type-select').value;
  startAgentStream({
    prefix: 'agent',
    targetType: 'invoice',
    targetId: state.activeAudit.audit_id,
    artifactType,
  });
}

function investigateReconciliation() {
  if (!state.recon || state.activeStreams.recon) return;
  startAgentStream({
    prefix: 'recon',
    targetType: 'reconciliation',
    targetId: state.recon.run_id,
    artifactType: 'drc01c_reply',
  });
}

function copyWorkProduct(prefix) {
  const txt = state.workProducts[prefix] || '';
  if (!txt) return;
  const fallbackCopy = () => {
    try {
      const ta = document.createElement('textarea');
      ta.value = txt;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      if (ok) {
        setStatus('Copied work product Markdown to clipboard.');
      } else {
        showToast('Clipboard copy was blocked by browser permissions. Use Download .md instead.', 'warn', 'Copy unavailable');
      }
    } catch (_) {
      showToast('Clipboard copy failed. Use Download .md instead.', 'warn', 'Copy unavailable');
    }
  };
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    navigator.clipboard.writeText(txt)
      .then(() => setStatus('Copied work product Markdown to clipboard.'))
      .catch(() => fallbackCopy());
  } else {
    fallbackCopy();
  }
}

function downloadWorkProduct(prefix, filename) {
  const txt = state.workProducts[prefix] || '';
  if (!txt) return;
  const blob = new Blob([txt], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------------------
// Tab 2: PR vs GSTR-2B Reconciliation
// ---------------------------------------------------------------------------

async function runDemoReconciliation() {
  const btn = document.getElementById('btn-run-recon');
  const origTxt = btn ? btn.textContent : '';
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Reconciling…';
  }
  setStatus('Running 4-bucket PR vs GSTR-2B reconciliation…', 0);
  try {
    const res = await apiFetch('/api/reconcile/demo', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    closeAgentStream('recon', { silent: true });
    state.recon = data.reconciliation;
    state.reconFilter = 'ALL';
    state.savedResolutions.reconciliation = null;
    resetAgentUI('recon');
    renderKPIs(data.kpis);
    renderReconciliation(state.recon);
    if (state.activeAudit) updateCrossCheckButton(state.activeAudit);
    setStatus('Reconciliation complete.');
  } catch (err) {
    setStatus(`Reconciliation error: ${err.message}`);
    showToast(err.message, 'error', 'Reconciliation failed');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = origTxt || 'Run GSTR-2B Reconciliation';
    }
  }
}

function toggleReconUploadDrawer() {
  const drawer = document.getElementById('recon-upload-drawer');
  if (drawer) drawer.classList.toggle('hidden');
}

async function submitCustomReconUpload() {
  const prInput = document.getElementById('recon-pr-file');
  const g2bInput = document.getElementById('recon-2b-file');
  if (!prInput || !prInput.files || !prInput.files[0]) {
    showToast('Select a Purchase Register CSV file.', 'warn', 'Missing CSV file');
    return;
  }
  if (!g2bInput || !g2bInput.files || !g2bInput.files[0]) {
    showToast('Select a GSTR-2B JSON file.', 'warn', 'Missing JSON file');
    return;
  }
  const btn = document.getElementById('btn-submit-recon-upload');
  const origTxt = btn ? btn.textContent : '';
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Reconciling…';
  }
  const fd = new FormData();
  fd.append('purchase_register', prInput.files[0]);
  fd.append('gstr2b', g2bInput.files[0]);
  setStatus('Uploading and reconciling custom PR & GSTR-2B files…', 0);
  try {
    const res = await apiFetch('/api/reconcile/upload', { method: 'POST', body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    closeAgentStream('recon', { silent: true });
    state.recon = data.reconciliation;
    state.reconFilter = 'ALL';
    state.savedResolutions.reconciliation = null;
    resetAgentUI('recon');
    renderKPIs(data.kpis);
    renderReconciliation(state.recon);
    if (state.activeAudit) updateCrossCheckButton(state.activeAudit);
    const drawer = document.getElementById('recon-upload-drawer');
    if (drawer) drawer.classList.add('hidden');
    setStatus(`Custom reconciliation complete (${state.recon.pr_row_count} PR vs ${state.recon.gstr2b_row_count} 2B).`);
  } catch (err) {
    setStatus(`Upload reconciliation error: ${err.message}`);
    showToast(err.message, 'error', 'Custom reconciliation failed');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = origTxt || 'Reconcile Uploaded Files';
    }
  }
}

async function resetToSampleDataset() {
  const btn = document.getElementById('btn-reset-sample-recon');
  const origTxt = btn ? btn.textContent : '';
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Resetting…';
  }
  setStatus('Resetting reconciliation to bundled sample dataset…', 0);
  try {
    const res = await apiFetch('/api/reconcile/reset', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    closeAgentStream('recon', { silent: true });
    state.recon = data.reconciliation;
    state.reconFilter = 'ALL';
    state.savedResolutions.reconciliation = null;
    resetAgentUI('recon');
    const drawer = document.getElementById('recon-upload-drawer');
    if (drawer) drawer.classList.add('hidden');
    renderKPIs(data.kpis);
    renderReconciliation(state.recon);
    if (state.activeAudit) updateCrossCheckButton(state.activeAudit);
    setStatus('Reverted to sample dataset (12 PR · 11 2B).');
  } catch (err) {
    setStatus(`Reset error: ${err.message}`);
    showToast(err.message, 'error', 'Could not reset dataset');
  } finally {
    if (btn) {
      btn.textContent = origTxt || 'Reset to Sample Dataset';
      btn.disabled = !state.recon || state.recon.dataset_source !== 'custom';
    }
  }
}

function renderReconciliation(r) {
  if (!r) return;
  const rPol = document.getElementById('recon-policy-ver');
  if (rPol) rPol.textContent = `Policy ${r.policy_version_id || 'v1.0'}`;
  const dsBadge = document.getElementById('recon-dataset-badge');
  if (dsBadge) {
    if (r.dataset_source === 'custom') {
      dsBadge.textContent = `Custom · ${r.pr_row_count} PR / ${r.gstr2b_row_count} 2B`;
      dsBadge.title = `PR: ${r.pr_filename || 'custom_pr.csv'} | 2B: ${r.gstr2b_filename || 'custom_gstr2b.json'}`;
    } else {
      dsBadge.textContent = `Sample · ${r.pr_row_count} PR / ${r.gstr2b_row_count} 2B`;
      dsBadge.title = 'Bundled sample dataset';
    }
  }
  const resetBtn = document.getElementById('btn-reset-sample-recon');
  if (resetBtn) {
    resetBtn.disabled = r.dataset_source !== 'custom';
    resetBtn.title = r.dataset_source === 'custom'
      ? 'Discard uploaded PR/2B and restore sample dataset'
      : 'Already using the sample dataset';
  }
  const draftDisabled = Boolean(state.activeStreams.recon);
  document.getElementById('btn-draft-drc01c').disabled = draftDisabled;
  const drawerDraftBtn = document.getElementById('btn-draft-drc01c-drawer');
  if (drawerDraftBtn) drawerDraftBtn.disabled = draftDisabled;
  const packReconBtn = document.getElementById('btn-pack-recon-top');
  if (packReconBtn) packReconBtn.disabled = false;
  const reconEmpty = document.getElementById('recon-empty-state');
  if (reconEmpty) reconEmpty.classList.add('hidden');
  document.getElementById('recon-buckets').classList.remove('hidden');
  document.getElementById('recon-workspace').classList.remove('hidden');

  const exposureEl = document.getElementById('recon-exposure-ledger');
  if (exposureEl) {
    const expRows = [
      ['PR Total ITC', fmtINR(r.total_pr_itc), ''],
      ['GSTR-2B ITC', fmtINR(r.total_2b_itc), 'text-[#0E9F6E]'],
      ['Rule 88D Variance', `${fmtINR(r.drc01c_variance_amount)} (+${r.drc01c_variance_pct}%)`, r.drc01c_triggered ? 'text-[#D92D20]' : ''],
      ['Bucket 3 (Missing 2B)', fmtINR(r.itc_at_risk_bucket3), 'text-[#D92D20]'],
      ['Sec 17(5) Blocked', fmtINR(r.blocked_itc_sec17_5), 'text-[#B54708]'],
      ['RCM Table 4(A)(3)', fmtINR(r.rcm_table_4a3_tax), ''],
    ];
    exposureEl.innerHTML = expRows.map(([k, val, cls]) => `
      <div class="kv-ledger-row">
        <span class="kv-ledger-key">${escapeHtml(k)}</span>
        <span class="kv-ledger-val ${cls}">${escapeHtml(val)}</span>
      </div>`).join('');
  }

  const banner = document.getElementById('drc01c-banner');
  if (r.drc01c_triggered) {
    banner.classList.remove('hidden');
    const drcThresholdPct = getActiveDrc01cPct();
    document.getElementById('drc01c-headline').textContent =
      `PR ITC (${fmtINR(r.total_pr_itc)}) exceeds GSTR-2B (${fmtINR(r.total_2b_itc)}) by ${fmtINR(r.drc01c_variance_amount)} (+${r.drc01c_variance_pct}%)`;
    document.getElementById('drc01c-sub').textContent =
      `Rule 88D / Form GST DRC-01C: GSTR-3B vs GSTR-2B ITC mismatch (Purchase Register used as claimed-ITC proxy). Variance threshold breached (>${drcThresholdPct}%). Bucket 3 supplier non-filing: ${fmtINR(r.itc_at_risk_bucket3)} · Sec 17(5) blocked in 2B: ${fmtINR(r.blocked_itc_sec17_5)} · RCM Table 4(A)(3) excluded: ${fmtINR(r.rcm_table_4a3_tax)}.`;
  } else {
    banner.classList.add('hidden');
  }

  const bc = r.bucket_counts || {};
  const pills = [
    ['ALL', `All Rows (${r.rows.length})`],
    ['BUCKET_1_EXACT', `Bucket 1: Exact (${bc.bucket_1_exact_match || 0})`],
    ['BUCKET_2_NORMALIZED', `Bucket 2: Normalized (${bc.bucket_2_normalized_match || 0})`],
    ['BUCKET_3_MISSING_IN_2B', `Bucket 3: Missing in 2B (${bc.bucket_3_timing_mismatch_missing_in_2b || 0})`],
    ['BUCKET_4_COMPLIANCE', `Bucket 4: Compliance / 17(5) / IMS (${bc.bucket_4_excess_2b_or_head_or_compliance || 0})`],
    ['RCM_EXCLUDED', `RCM Table 4(A)(3) Excluded (${bc.rcm_self_invoice_excluded || 0})`],
  ];
  document.getElementById('recon-buckets').innerHTML = pills
    .map(([key, label]) => {
      const active = state.reconFilter === key;
      return `<button onclick="setReconFilter('${key}')" class="px-3 py-1.5 rounded-full text-xs font-semibold border transition ${
        active
          ? 'bg-slate-900 text-white border-slate-900'
          : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
      }">${escapeHtml(label)}</button>`;
    })
    .join('');

  const bucketMeta = {
    BUCKET_1_EXACT: ['B1 Exact', 'bg-emerald-100 text-emerald-800'],
    BUCKET_2_NORMALIZED: ['B2 Normalized', 'bg-sky-100 text-sky-800'],
    BUCKET_3_MISSING_IN_2B: ['B3 Missing 2B', 'bg-rose-100 text-rose-800'],
    BUCKET_4_COMPLIANCE: ['B4 Compliance', 'bg-amber-100 text-amber-900'],
    RCM_EXCLUDED: ['RCM 4(A)(3)', 'bg-indigo-100 text-indigo-800'],
  };

  const rows = state.reconFilter === 'ALL' ? r.rows : r.rows.filter((x) => x.bucket === state.reconFilter);
  document.getElementById('recon-tbody').innerHTML = rows
    .map((row) => {
      const [blabel, bcls] = bucketMeta[row.bucket] || [row.bucket, 'bg-slate-100 text-slate-700'];
      const invLine = row.pr_invoice_no && row.gstr2b_invoice_no && row.pr_invoice_no !== row.gstr2b_invoice_no
        ? `${row.pr_invoice_no} ↔ ${row.gstr2b_invoice_no}`
        : (row.pr_invoice_no || row.gstr2b_invoice_no || '—');
      const flagsHtml = (row.flags || [])
        .map((f) => `<span class="inline-block px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-[10px] font-mono text-slate-700 mr-1 mb-1">${escapeHtml(f)}</span>`)
        .join('');
      const rowInvKey = normInvKeyClient(row.pr_invoice_no || row.gstr2b_invoice_no || '');
      const rowGstinUpper = String(row.supplier_gstin || 'UNREGISTERED').trim().toUpperCase();
      const linkedAudit = findAuditForReconRow(row);
      const inspectLink = linkedAudit
        ? `<button type="button" data-action="inspect-recon-row" data-inv-key="${escapeHtml(rowInvKey)}" data-gstin="${escapeHtml(rowGstinUpper)}" class="ml-1.5 inline-flex items-center px-1.5 py-0.5 rounded bg-[#635BFF]/[0.08] text-[#5249F5] border border-[#635BFF]/20 text-[9px] font-mono font-semibold hover:bg-[#635BFF]/[0.14]">Inspect Scan ↗</button>`
        : '';
      return `
        <tr data-inv-key="${escapeHtml(rowInvKey)}" class="hover:bg-slate-50/80 align-top">
          <td class="px-3 py-2.5 whitespace-nowrap"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${bcls}">${escapeHtml(blabel)}</span></td>
          <td class="px-3 py-2.5">
            <div class="font-semibold text-slate-900 flex items-center flex-wrap gap-1">${escapeHtml(row.supplier_name)}${inspectLink}</div>
            <div class="font-mono text-[10px] text-slate-500">${escapeHtml(row.doc_type)} · ${escapeHtml(invLine)} · ${escapeHtml(row.supplier_gstin)}</div>
            <div class="text-[11px] text-slate-600 mt-0.5">${escapeHtml(row.note)}</div>
          </td>
          <td class="px-3 py-2.5 text-right font-mono">${row.pr_total_tax ? fmtINR(row.pr_total_tax) : '—'}</td>
          <td class="px-3 py-2.5 text-right font-mono">${row.g2b_total_tax ? fmtINR(row.g2b_total_tax) : '—'}</td>
          <td class="px-3 py-2.5 text-right font-mono font-semibold ${row.tax_variance > 1 ? 'text-rose-700' : row.tax_variance < -1 ? 'text-amber-700' : 'text-slate-600'}">${fmtINR(row.tax_variance)}</td>
          <td class="px-3 py-2.5">${flagsHtml}</td>
        </tr>`;
    })
    .join('');

  const curRes = state.savedResolutions.reconciliation;
  if (curRes && curRes.target_id && curRes.target_id !== r.run_id) {
    state.savedResolutions.reconciliation = null;
    if (!state.activeStreams.recon) {
      resetAgentUI('recon');
    }
  } else if (curRes && !state.activeStreams.recon) {
    const banner = document.getElementById('recon-stale-banner');
    const outMd = document.getElementById('recon-output-md');
    const staleNeeded = (curRes.policy_version_id || 'v1.0') !== getCurrentActivePolicyVersion();
    const bannerShown = banner && !banner.classList.contains('hidden');
    if (!outMd || !outMd.innerHTML || state.workProducts.recon !== curRes.markdown_output || bannerShown !== staleNeeded) {
      restoreAgentResolution('recon', curRes);
    }
  }
}

function setReconFilter(f) {
  state.reconFilter = f;
  renderReconciliation(state.recon);
}

// ---------------------------------------------------------------------------
// Drag & Drop File Upload
// ---------------------------------------------------------------------------

function wireUpload() {
  const zone = document.getElementById('upload-dropzone');
  const input = document.getElementById('upload-input');
  zone.addEventListener('click', (e) => {
    if (e.target !== input) input.click();
  });
  input.addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    e.target.value = '';
    if (file) uploadInvoiceFile(file);
  });
  zone.addEventListener('dragover', (e) => {
    e.preventDefault();
    zone.classList.add('border-indigo-500', 'bg-indigo-50/40');
  });
  zone.addEventListener('dragleave', () => {
    zone.classList.remove('border-indigo-500', 'bg-indigo-50/40');
  });
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('border-indigo-500', 'bg-indigo-50/40');
    if (e.dataTransfer.files && e.dataTransfer.files[0]) uploadInvoiceFile(e.dataTransfer.files[0]);
  });
}

async function uploadInvoiceFile(file) {
  const reqId = ++state.auditReqSeq;
  const prevAudit = state.activeAudit;
  const prevPreview = state.previewState;
  const fd = new FormData();
  fd.append('file', file);
  const isPdf = String(file.name || '').toLowerCase().endsWith('.pdf') || file.type === 'application/pdf';
  const objUrl = URL.createObjectURL(file);
  showOptimisticDocPreview(objUrl, file.name, `Auditing ${file.name}…`, isPdf);
  setStatus(`Uploading and auditing ${file.name}…`, 0);
  try {
    const res = await apiFetch('/api/invoices/upload', { method: 'POST', body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    state.auditByFile[data.audit.filename] = data.audit;
    state.uploadedAudits = [
      data.audit,
      ...(state.uploadedAudits || []).filter((a) => a.audit_id !== data.audit.audit_id && a.filename !== data.audit.filename),
    ];
    renderKPIs(data.kpis);
    updateDemoCards();
    if (reqId !== state.auditReqSeq) {
      setStatus(`Uploaded invoice audited in ${data.audit.latency_ms}ms.`);
      return;
    }
    hideOptimisticDocPreview();
    renderInvoiceAudit(data.audit);
    setStatus(`Uploaded invoice audited in ${data.audit.latency_ms}ms.`);
  } catch (err) {
    if (reqId === state.auditReqSeq) {
      restoreDocInspectorAfterError(prevAudit, prevPreview);
    }
    setStatus(`Upload failed: ${err.message}`);
    showToast(err.message, 'error', `Upload audit failed (${file.name})`);
  } finally {
    setTimeout(() => URL.revokeObjectURL(objUrl), 15000);
  }
}

// ---------------------------------------------------------------------------
// Tab 3: Regulatory Policy Gate (HITL)
// ---------------------------------------------------------------------------

function applyPolicyPayload(data) {
  state.policyState = {
    active_policy: data.active_policy,
    versions: data.versions || [],
    proposals: data.proposals || [],
    fixtures: data.fixtures || state.policyState.fixtures || [],
    decision_model: data.decision_model || state.policyState.decision_model,
  };
  if (data.proposal && data.proposal.proposal_id) {
    state.activeProposalId = data.proposal.proposal_id;
  }
  if (data.kpis) {
    renderKPIs(data.kpis);
  }
  if (Array.isArray(data.audits)) {
    const uploadedNext = [];
    data.audits.forEach((a) => {
      state.auditByFile[a.filename] = a;
      if (!a.is_demo) uploadedNext.push(a);
    });
    state.uploadedAudits = uploadedNext;
    updateDemoCards();
    if (state.activeAudit && state.auditByFile[state.activeAudit.filename]) {
      renderInvoiceAudit(state.auditByFile[state.activeAudit.filename]);
    }
  }
  if (data.recon) {
    state.recon = data.recon;
    renderReconciliation(state.recon);
  }
  renderPolicyState();
}

function getActiveProposal() {
  const props = state.policyState.proposals || [];
  if (!props.length) return null;
  if (state.activeProposalId) {
    const hit = props.find((p) => p.proposal_id === state.activeProposalId);
    if (hit) return hit;
  }
  return props[0];
}

function selectProposal(proposalId) {
  state.activeProposalId = proposalId;
  renderPolicyState();
}

function formatProposalSource(src) {
  if (src === 'fixture') return 'CBIC Circular';
  if (src === 'live_search') return 'CBIC Web Scan';
  if (src === 'manual_paste') return 'Manual Entry';
  return src || 'CBIC Circular';
}

async function ingestPolicyFixture(fixtureId) {
  const fixtureBtns = Array.from(document.querySelectorAll('.policy-fixture-btn'));
  fixtureBtns.forEach((b) => { b.disabled = true; });
  const clickedBtn = fixtureBtns.find((b) => b.dataset.fixtureId === fixtureId);
  const badgeEl = clickedBtn ? (clickedBtn.querySelector('[data-fixture-badge]') || clickedBtn.querySelector('span')) : null;
  const origBadge = badgeEl ? badgeEl.textContent : '';
  if (badgeEl) badgeEl.textContent = 'Staging…';
  setStatus('Evaluating CBIC circular and simulating portfolio blast radius…', 0);
  try {
    const res = await apiFetch('/api/policy/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fixture_id: fixtureId }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    applyPolicyPayload(data);
    setStatus(`Staged ${data.proposal.proposal_id} (${data.proposal.status}).`);
  } catch (err) {
    setStatus(`Policy ingest error: ${err.message}`);
    showToast(err.message, 'error', 'Policy ingestion failed');
  } finally {
    if (badgeEl) badgeEl.textContent = origBadge;
    fixtureBtns.forEach((b) => { b.disabled = false; });
  }
}

async function ingestManualPolicy() {
  const text = (document.getElementById('policy-manual-text').value || '').trim();
  const label = (document.getElementById('policy-manual-label').value || '').trim();
  if (!text) {
    showToast('Paste CBIC notification text first.', 'warn', 'Missing notification text');
    return;
  }
  const btn = document.getElementById('btn-stage-manual');
  btn.disabled = true;
  btn.textContent = 'Staging Circular…';
  setStatus('Evaluating statutory safety gate and extracting parameter diff…', 0);
  try {
    const res = await apiFetch('/api/policy/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source_type: 'manual_paste', source_label: label, text }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    applyPolicyPayload(data);
    setStatus(`Staged custom notification (${data.proposal.status}).`);
  } catch (err) {
    setStatus(`Policy ingest error: ${err.message}`);
    showToast(err.message, 'error', 'Policy ingestion failed');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Stage Custom Notification';
  }
}

async function scanLiveCBIC() {
  const query = (document.getElementById('policy-live-query').value || '').trim();
  const btn = document.getElementById('btn-scan-cbic');
  btn.disabled = true;
  btn.textContent = 'Scanning…';
  setStatus('Scanning official CBIC notifications and circulars…', 0);
  try {
    const res = await apiFetch('/api/policy/scan-live', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    applyPolicyPayload(data);
    setStatus(`Live CBIC scan staged (${data.proposal.status}).`);
  } catch (err) {
    setStatus(`Live scan error: ${err.message}`);
    showToast(err.message, 'error', 'Live CBIC scan failed');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Scan Live';
  }
}

function addOverrideEditorRow(ov = { hsn_prefix: '', allowed_rates: [18], effective_from: '', effective_to: '', description: '' }) {
  const wrap = document.getElementById('edit-hsn-rows');
  const row = document.createElement('div');
  row.className = 'hsn-editor-row grid grid-cols-12 gap-1 items-center p-1.5 rounded-md bg-slate-50 border border-slate-200';
  row.innerHTML = `
    <input type="text" data-k="hsn_prefix" value="${escapeHtml(ov.hsn_prefix || '')}" placeholder="HSN" class="col-span-3 rounded border border-slate-300 px-1.5 py-1 text-[11px] font-mono bg-white" />
    <input type="text" data-k="allowed_rates" value="${escapeHtml((ov.allowed_rates || []).join(','))}" placeholder="5 or 12,18" class="col-span-2 rounded border border-slate-300 px-1.5 py-1 text-[11px] font-mono bg-white" />
    <input type="date" data-k="effective_from" value="${escapeHtml(ov.effective_from || '')}" class="col-span-3 rounded border border-slate-300 px-1 py-1 text-[10px] font-mono bg-white min-w-0" />
    <input type="date" data-k="effective_to" value="${escapeHtml(ov.effective_to || '')}" class="col-span-3 rounded border border-slate-300 px-1 py-1 text-[10px] font-mono bg-white min-w-0" />
    <button type="button" onclick="this.parentElement.remove()" class="col-span-1 text-rose-600 hover:text-rose-800 text-xs font-bold">×</button>
  `;
  wrap.appendChild(row);
}

function _collectEditedPatch(prop) {
  const overrides = [];
  document.querySelectorAll('#edit-hsn-rows .hsn-editor-row').forEach((row) => {
    const prefix = row.querySelector('[data-k="hsn_prefix"]').value.trim();
    const ratesRaw = row.querySelector('[data-k="allowed_rates"]').value.trim();
    const effFrom = row.querySelector('[data-k="effective_from"]').value.trim();
    const effTo = row.querySelector('[data-k="effective_to"]').value.trim() || null;
    if (!prefix || !ratesRaw) return;
    const rates = ratesRaw.split(',').map((x) => parseFloat(x.trim())).filter((n) => !Number.isNaN(n));
    if (!rates.length) return;
    overrides.push({
      hsn_prefix: prefix,
      allowed_rates: rates,
      effective_from: effFrom || document.getElementById('edit-prop-from').value.trim() || '2025-09-22',
      effective_to: effTo,
      description: document.getElementById('edit-prop-title').value.trim(),
    });
  });

  const numOrNull = (id) => {
    const v = (document.getElementById(id).value || '').trim();
    if (v === '') return null;
    const n = Number(v);
    return Number.isNaN(n) ? null : n;
  };

  return {
    ...prop.patch,
    classification: (overrides.length > 0 || numOrNull('edit-rule37-days') !== null || numOrNull('edit-rcm-days') !== null || numOrNull('edit-drc-pct') !== null)
      ? 'EXECUTABLE_POLICY_DIFF'
      : prop.patch.classification,
    title: document.getElementById('edit-prop-title').value.trim(),
    notification_ref: document.getElementById('edit-prop-ref').value.trim(),
    effective_from: document.getElementById('edit-prop-from').value.trim() || null,
    effective_to: document.getElementById('edit-prop-to').value.trim() || null,
    hsn_rate_overrides_upsert: overrides,
    rule37_unpaid_days: numOrNull('edit-rule37-days'),
    rcm_self_invoice_days: numOrNull('edit-rcm-days'),
    drc01c_variance_pct: numOrNull('edit-drc-pct'),
  };
}

async function saveProposalEdits() {
  const prop = getActiveProposal();
  if (!prop) return;
  const btn = document.getElementById('btn-recalc-dryrun');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Recalculating…';
  }
  const patch = _collectEditedPatch(prop);
  setStatus('Recalculating deterministic blast-radius dry run…', 0);
  try {
    const res = await apiFetch(`/api/policy/proposals/${encodeURIComponent(prop.proposal_id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    applyPolicyPayload(data);
    setStatus('Dry-run recalculated.');
  } catch (err) {
    setStatus(`Update failed: ${err.message}`);
    showToast(err.message, 'error', 'Could not recalculate dry-run');
    renderPolicyState();
  }
}

async function approveActiveProposal() {
  const prop = getActiveProposal();
  if (!prop) return;
  const approveBtn = document.getElementById('btn-approve-policy');
  const rejectBtn = document.getElementById('btn-reject-policy');
  if (approveBtn) {
    approveBtn.disabled = true;
    approveBtn.textContent = 'Activating…';
  }
  if (rejectBtn) rejectBtn.disabled = true;
  const reviewer_name = (document.getElementById('signoff-name').value || '').trim() || 'CA Reviewer';
  const reviewer_note = (document.getElementById('signoff-note').value || '').trim();
  const reevaluate_open_audits = Boolean(document.getElementById('signoff-reeval').checked);
  setStatus('Approving policy version and re-evaluating open audits…', 0);
  try {
    const res = await apiFetch(`/api/policy/proposals/${encodeURIComponent(prop.proposal_id)}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reviewer_name, reviewer_note, reevaluate_open_audits }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    applyPolicyPayload(data);
    setStatus(`Approved ${data.policy_version.version_id} (${data.reevaluated_audits} audit(s) re-evaluated · 0 LLM tokens).`);
  } catch (err) {
    setStatus(`Approval blocked: ${err.message}`);
    showToast(err.message, 'error', 'Approval blocked');
    renderPolicyState();
  }
}

async function rejectActiveProposal() {
  const prop = getActiveProposal();
  if (!prop) return;
  const approveBtn = document.getElementById('btn-approve-policy');
  const rejectBtn = document.getElementById('btn-reject-policy');
  if (approveBtn) approveBtn.disabled = true;
  if (rejectBtn) {
    rejectBtn.disabled = true;
    rejectBtn.textContent = 'Rejecting…';
  }
  const reviewer_name = (document.getElementById('signoff-name').value || '').trim() || 'CA Reviewer';
  const reviewer_note = (document.getElementById('signoff-note').value || '').trim() || 'Rejected by reviewer.';
  setStatus(`Rejecting proposal ${prop.proposal_id}…`, 0);
  try {
    const res = await apiFetch(`/api/policy/proposals/${encodeURIComponent(prop.proposal_id)}/reject`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reviewer_name, reviewer_note }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    applyPolicyPayload(data);
    setStatus(`Rejected proposal ${prop.proposal_id}.`);
  } catch (err) {
    setStatus(`Reject failed: ${err.message}`);
    showToast(err.message, 'error', 'Reject blocked');
    renderPolicyState();
  } finally {
    if (rejectBtn) rejectBtn.textContent = 'Reject';
  }
}

async function rollbackPolicyVersion(versionId) {
  const resetBtn = document.getElementById('btn-reset-v1');
  const rbBtns = Array.from(document.querySelectorAll('#policy-versions-list button'));
  if (resetBtn) resetBtn.disabled = true;
  rbBtns.forEach((b) => { b.disabled = true; });
  setStatus(`Rolling back active policy to ${versionId}…`, 0);
  try {
    const res = await apiFetch(`/api/policy/rollback/${encodeURIComponent(versionId)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reevaluate_open_audits: true }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    applyPolicyPayload(data);
    setStatus(`Rolled back to ${versionId} (${data.reevaluated_audits} audit(s) refreshed · 0 LLM tokens).`);
  } catch (err) {
    setStatus(`Rollback failed: ${err.message}`);
    showToast(err.message, 'error', 'Rollback failed');
    renderPolicyState();
  } finally {
    syncTrustControls();
  }
}

function renderPolicyState() {
  const ps = state.policyState || {};
  const proposals = ps.proposals || [];
  const versions = ps.versions || [];

  // Staged Queue
  document.getElementById('policy-queue-count').textContent = `${proposals.length} staged`;
  const listEl = document.getElementById('policy-proposals-list');
  const activeProp = getActiveProposal();
  if (!proposals.length) {
    listEl.innerHTML = '<div class="text-xs text-[#697386] py-2">No proposals staged yet. Select a CBIC circular above or paste custom text.</div>';
  } else {
    const stColor = {
      PENDING: 'bg-indigo-100 text-indigo-800',
      APPROVED: 'bg-emerald-100 text-emerald-800',
      REJECTED: 'bg-slate-200 text-slate-700',
      BLOCKED_GUARDRAIL: 'bg-rose-100 text-rose-800',
    };
    listEl.innerHTML = proposals.map((p) => {
      const sel = activeProp && activeProp.proposal_id === p.proposal_id;
      const syntheticPill = p.source_type === 'fixture'
        ? `<span class="px-1 py-0.5 rounded text-[8px] font-mono font-semibold bg-slate-100 text-slate-600 border border-slate-200 mr-1">SYNTHETIC DEMO</span>`
        : '';
      return `
        <button onclick="selectProposal('${p.proposal_id}')" class="w-full text-left p-2 rounded-lg border transition ${sel ? 'border-indigo-500 bg-indigo-50/60 ring-1 ring-indigo-400' : 'border-slate-200 hover:bg-slate-50'}">
          <div class="flex items-start justify-between gap-2">
            <span class="text-xs font-semibold text-slate-900 truncate">${escapeHtml(p.patch.title || p.source_label)}</span>
            <span class="px-1.5 py-0.5 rounded text-[9px] font-bold shrink-0 ${stColor[p.status] || stColor.REJECTED}">${escapeHtml(p.status)}</span>
          </div>
          <div class="text-[10px] text-slate-500 mt-0.5 flex justify-between items-center font-mono">
            <span class="truncate">${syntheticPill}${escapeHtml(formatProposalSource(p.source_type))}</span>
            <span class="shrink-0 ml-1">${p.blast_radius.invoices_flipped} flip(s) · ${p.blast_radius.net_itc_delta >= 0 ? '+' : ''}${fmtINR(p.blast_radius.net_itc_delta)}</span>
          </div>
        </button>`;
    }).join('');
  }

  // Center + Blast Radius
  const centerEmpty = document.getElementById('policy-center-empty');
  const centerContent = document.getElementById('policy-center-content');
  const blastEmpty = document.getElementById('blast-empty');
  const blastContent = document.getElementById('blast-content');

  if (!activeProp) {
    centerEmpty.classList.remove('hidden');
    centerContent.classList.add('hidden');
    blastEmpty.classList.remove('hidden');
    blastContent.classList.add('hidden');
  } else {
    centerEmpty.classList.add('hidden');
    centerContent.classList.remove('hidden');
    blastEmpty.classList.add('hidden');
    blastContent.classList.remove('hidden');

    const g = activeProp.decision_gate;
    const vb = document.getElementById('gate-verdict-badge');
    vb.textContent = g.gate_passed ? 'GATE PASSED' : 'LOCKED · BLOCKED';
    vb.className = `px-2 py-0.5 rounded-full text-[10px] font-bold ${g.gate_passed ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'}`;
    const gateModelsEl = document.getElementById('gate-models-meta');
    const gateTokensEl = document.getElementById('gate-tokens-meta');
    if (gateModelsEl) {
      const decModel = g.model_used || state.policyState.decision_model || window.__INITIAL_STATE__.decisionModel || 'gemini-decision-2';
      gateModelsEl.textContent = g.gate_passed
        ? `${decModel} · ${window.__INITIAL_STATE__.agentModel || 'gemini-4-neon'}`
        : `${decModel} · Neon short-circuited (0 tok)`;
    }
    if (gateTokensEl) {
      gateTokensEl.textContent = `${Number(activeProp.tokens_used || 0).toLocaleString('en-IN')} tok`;
    }

    const meterItems = [
      ['Parameter Schema Fit', g.fits_parameter_schema, g.fits_confidence, 0.60],
      ['Explicit Effective Date', g.has_explicit_effective_date, g.date_confidence, 0.55],
      ['Binding Notification', g.is_binding_notification, g.binding_confidence, 0.50],
    ];
    document.getElementById('gate-meters').innerHTML = meterItems.map(([lbl, p, conf, thr]) => {
      const pct = Math.round(p * 100);
      const ok = p >= thr;
      return `
        <div>
          <div class="flex justify-between text-[11px]">
            <span class="font-semibold text-slate-700">${escapeHtml(lbl)}</span>
            <span class="font-mono ${ok ? 'text-emerald-700' : 'text-rose-700'}">${pct}% (conf ${Math.round(conf * 100)}%)</span>
          </div>
          <div class="w-full h-2 rounded-full bg-slate-100 overflow-hidden mt-0.5">
            <div class="h-full rounded-full ${ok ? 'bg-emerald-500' : 'bg-rose-500'}" style="width:${Math.max(2, pct)}%"></div>
          </div>
        </div>`;
    }).join('');

    const brEl = document.getElementById('gate-block-reasons');
    if (g.block_reasons && g.block_reasons.length) {
      brEl.classList.remove('hidden');
      brEl.innerHTML = g.block_reasons.map((r) => `<div>• ${escapeHtml(r)}</div>`).join('');
    } else {
      brEl.classList.add('hidden');
    }

    const provEl = document.getElementById('policy-source-provenance');
    if (provEl) {
      if (activeProp.source_type === 'fixture') {
        provEl.innerHTML = `
          <div class="flex items-center justify-between gap-2 flex-wrap">
            <span class="px-1.5 py-0.5 rounded border border-slate-200 bg-slate-100 text-slate-700 text-[9px] font-mono font-semibold">SYNTHETIC DEMO</span>
            <span class="text-[10px] font-mono text-[#697386] truncate">${escapeHtml(activeProp.source_label || '')}</span>
          </div>
          <div class="text-[10px] text-[#697386]">Demo notifications are synthetic. Use Scan Live for real CBIC content.</div>`;
        provEl.classList.remove('hidden');
      } else {
        const showProv =
          activeProp.source_type === 'live_search' ||
          activeProp.source_type === 'manual_paste' ||
          Boolean(activeProp.source_url) ||
          Boolean(activeProp.fetched_at);
        if (showProv) {
          const verified = Boolean(activeProp.source_verified);
          const badgeCls = verified
            ? 'bg-emerald-100 text-emerald-800 border-emerald-200'
            : 'bg-amber-100 text-amber-900 border-amber-200';
          const badgeLabel = verified ? 'CBIC-domain citation' : 'Unverified source';
          const parts = [
            `<div class="flex items-center justify-between gap-2 flex-wrap">`,
            `<span class="px-1.5 py-0.5 rounded border text-[9px] font-mono font-semibold ${badgeCls}">${escapeHtml(badgeLabel)}</span>`,
            activeProp.fetched_at
              ? `<span class="text-[10px] font-mono text-[#697386]">Fetched: ${escapeHtml(activeProp.fetched_at)}</span>`
              : '',
            `</div>`,
          ];
          if (activeProp.source_url && isSafeHttpUrl(activeProp.source_url)) {
            const safeSrcUrl = activeProp.source_url.trim();
            parts.push(
              `<div class="truncate"><a href="${escapeHtml(safeSrcUrl)}" target="_blank" rel="noopener noreferrer" class="text-[10px] font-mono text-sky-800 hover:underline">${escapeHtml(safeSrcUrl)}</a></div>`
            );
          }
          if (activeProp.source_type === 'live_search') {
            parts.push(
              `<div class="text-[10px] font-medium text-[#B54708]">AI-summarised web content — verify against the source link before approving.</div>`
            );
          }
          provEl.innerHTML = parts.join('');
          provEl.classList.remove('hidden');
        } else {
          provEl.classList.add('hidden');
          provEl.innerHTML = '';
        }
      }
    }

    const citEl = document.getElementById('policy-citations');
    const validPolicyCits = Array.isArray(activeProp.search_citations)
      ? activeProp.search_citations.filter((c) => c && isSafeHttpUrl(c.url))
      : [];
    if (validPolicyCits.length) {
      citEl.classList.remove('hidden');
      citEl.innerHTML = validPolicyCits.map((c) => {
        const safeUrl = c.url.trim();
        return `
        <a href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer" class="px-2 py-0.5 rounded-full bg-sky-50 border border-sky-200 text-sky-800 hover:bg-sky-100 text-[10px] font-medium truncate max-w-[200px]">${escapeHtml(c.title || safeUrl)}</a>
      `;
      }).join('');
    } else {
      citEl.classList.add('hidden');
      citEl.innerHTML = '';
    }

    // Editable Form
    const pc = document.getElementById('prop-class-badge');
    pc.textContent = activeProp.patch.classification;
    pc.className = `px-2 py-0.5 rounded text-[10px] font-mono font-semibold ${activeProp.patch.classification === 'EXECUTABLE_POLICY_DIFF' ? 'bg-emerald-50 text-emerald-700 border border-emerald-200' : 'bg-amber-50 text-amber-800 border border-amber-200'}`;

    document.getElementById('edit-prop-title').value = activeProp.patch.title || '';
    document.getElementById('edit-prop-ref').value = activeProp.patch.notification_ref || '';
    document.getElementById('edit-prop-from').value = activeProp.patch.effective_from || '';
    document.getElementById('edit-prop-to').value = activeProp.patch.effective_to || '';
    document.getElementById('edit-rule37-days').value = activeProp.patch.rule37_unpaid_days ?? '';
    document.getElementById('edit-rcm-days').value = activeProp.patch.rcm_self_invoice_days ?? '';
    document.getElementById('edit-drc-pct').value = activeProp.patch.drc01c_variance_pct ?? '';

    const hsnWrap = document.getElementById('edit-hsn-rows');
    hsnWrap.innerHTML = '';
    (activeProp.patch.hsn_rate_overrides_upsert || []).forEach((ov) => addOverrideEditorRow(ov));

    const isPartnerCA = state.activeRole === 'partner_ca';
    const canApprove = activeProp.status === 'PENDING' && g.gate_passed && isPartnerCA;
    const canReject = (activeProp.status === 'PENDING' || activeProp.status === 'BLOCKED_GUARDRAIL') && isPartnerCA;
    const approveBtn = document.getElementById('btn-approve-policy');
    approveBtn.disabled = !canApprove;
    approveBtn.textContent = activeProp.status === 'APPROVED'
      ? `Approved → ${activeProp.resulting_version_id || ''}`
      : activeProp.status === 'REJECTED'
        ? 'Rejected'
        : !isPartnerCA && activeProp.status === 'PENDING'
          ? 'Locked · Partner CA Required'
          : canApprove
            ? 'Approve & Activate'
            : 'Approve Locked (Guardrail)';
    const rejectBtn = document.getElementById('btn-reject-policy');
    rejectBtn.disabled = !canReject;
    rejectBtn.title = !isPartnerCA ? 'Partner CA sign-off required to reject proposals' : '';
    const recalcBtn = document.getElementById('btn-recalc-dryrun');
    const isFinalized = activeProp.status === 'APPROVED' || activeProp.status === 'REJECTED';
    const canRecalc = !isFinalized && isPartnerCA;
    recalcBtn.disabled = !canRecalc;
    recalcBtn.textContent = !isPartnerCA && !isFinalized
      ? 'Locked · Partner CA Required'
      : 'Recalculate Blast-Radius Dry Run';
    recalcBtn.title = !isPartnerCA
      ? 'Partner CA sign-off required to modify staged policy parameters'
      : isFinalized
        ? `Finalized (${activeProp.status}) proposals cannot be modified`
        : 'Save edited patch parameters and recompute blast radius';

    // Blast Radius
    const bl = activeProp.blast_radius;
    document.getElementById('blast-base-ver').textContent = `vs ${bl.base_policy_version}`;
    const evalProvEl = document.getElementById('blast-eval-provenance');
    if (evalProvEl) {
      const provenance = bl.evaluation_provenance
        || (bl.source_mode === 'audited_only' ? 'live_audited' : 'baseline_demo_fixture');
      const label = bl.evaluation_provenance_label
        || (provenance === 'live_audited'
          ? 'Live-audited invoices'
          : provenance === 'mixed_live_and_baseline'
            ? 'Mixed: live audits + baseline demo fixture'
            : 'Baseline demo fixture');
      const tone = provenance === 'live_audited'
        ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
        : provenance === 'mixed_live_and_baseline'
          ? 'bg-amber-50 text-amber-900 border-amber-200'
          : 'bg-slate-100 text-slate-700 border-slate-200';
      const fallbackCount = Array.isArray(bl.baseline_fallback_filenames) ? bl.baseline_fallback_filenames.length : 0;
      const liveCount = Array.isArray(bl.live_audited_filenames) ? bl.live_audited_filenames.length : 0;
      const detail = provenance === 'live_audited'
        ? `${liveCount || bl.invoices_evaluated || 0} invoice(s) from saved audits`
        : provenance === 'mixed_live_and_baseline'
          ? `${liveCount} live-audited · ${fallbackCount} from demo_data/ground_truth.json`
          : `${fallbackCount || bl.invoices_evaluated || 0} unaudited demo invoice(s) from ground_truth.json`;
      evalProvEl.classList.remove('hidden');
      evalProvEl.classList.add('flex');
      evalProvEl.innerHTML = `
        <span class="px-1.5 py-0.5 rounded border text-[9px] font-mono font-semibold ${tone}">${escapeHtml(label)}</span>
        <span class="text-[10px] text-[#697386]">${escapeHtml(detail)}</span>`;
    }
    document.getElementById('blast-flipped').textContent = String(bl.invoices_flipped);
    const deltaEl = document.getElementById('blast-itc-delta');
    deltaEl.textContent = `${bl.net_itc_delta >= 0 ? '+' : ''}${fmtINR(bl.net_itc_delta)}`;
    deltaEl.className = `text-xl font-black tabular-nums ${bl.net_itc_delta > 0 ? 'text-emerald-700' : bl.net_itc_delta < 0 ? 'text-rose-700' : 'text-slate-700'}`;

    const rNote = document.getElementById('blast-recon-note');
    const rLines = [`<div><strong>DRC-01C Notice:</strong> ${bl.recon_drc01c_before ? 'TRIGGERED' : 'CLEAR'} → ${bl.recon_drc01c_after ? 'TRIGGERED' : 'CLEAR'}</div>`];
    (bl.recon_flag_changes || []).forEach((fc) => rLines.push(`<div class="font-mono text-[10px] text-indigo-800">• ${escapeHtml(fc)}</div>`));
    rNote.innerHTML = rLines.join('');

    document.getElementById('blast-diff-list').innerHTML = (bl.invoice_diffs || []).map((d) => {
      const cls = d.flipped
        ? (d.itc_delta > 0 ? 'border-emerald-300 bg-emerald-50/70' : 'border-rose-300 bg-rose-50/70')
        : 'border-slate-200 bg-white';
      const overNote = d.line_overcharge_delta > 0
        ? `<div class="text-[10px] text-rose-700 font-semibold mt-0.5">Line HSN excess tax: ${fmtINR(d.line_overcharge_delta)}</div>`
        : '';
      return `
        <div class="rounded-lg border p-2 ${cls}">
          <div class="flex items-center justify-between gap-2 text-xs">
            <span class="font-bold text-slate-900">${escapeHtml(d.invoice_no)} <span class="font-mono font-normal text-[10px] text-slate-500">HSN ${escapeHtml(d.hsn_code)}</span></span>
            <span class="font-mono text-[10px] font-bold ${d.flipped ? (d.itc_delta > 0 ? 'text-emerald-800' : 'text-rose-800') : 'text-slate-500'}">${escapeHtml(d.before_decision)} → ${escapeHtml(d.after_decision)}</span>
          </div>
          <div class="flex justify-between text-[10px] text-slate-600 mt-0.5">
            <span>${escapeHtml(d.supplier_name)}</span>
            <span class="font-mono font-semibold">${d.itc_delta >= 0 ? '+' : ''}${fmtINR(d.itc_delta)}</span>
          </div>
          ${overNote}
        </div>`;
    }).join('');
  }

  // Version Ledger
  const isJunior = state.activeRole === 'junior_associate';
  document.getElementById('policy-versions-list').innerHTML = versions.map((v) => {
    const ovs = (v.parameters && v.parameters.hsn_rate_overrides) || [];
    const ovSummary = ovs.length
      ? ovs.map((o) => `HSN ${o.hsn_prefix} → [${o.allowed_rates.join('/')}%]`).join(' · ')
      : 'Global GST 2.0 defaults (0/5/18/40%)';
    const recShort = v.record_sha256 ? v.record_sha256.slice(0, 10) : '—';
    const prevShort = v.prev_policy_sha256 ? v.prev_policy_sha256.slice(0, 8) : '00000000';
    return `
      <div class="rounded-lg border p-2.5 ${v.is_active ? 'border-emerald-400 bg-emerald-50/50' : 'border-slate-200 bg-white'}">
        <div class="flex items-center justify-between gap-2">
          <div class="flex items-center gap-1.5 min-w-0">
            <span class="px-1.5 py-0.5 rounded font-mono text-[10px] font-bold ${v.is_active ? 'bg-emerald-600 text-white' : 'bg-slate-200 text-slate-700'}">${escapeHtml(v.version_id)}</span>
            <span class="text-xs font-semibold text-slate-900 truncate">${escapeHtml(v.title)}</span>
          </div>
          ${v.is_active
            ? '<span class="text-[10px] font-bold text-emerald-700 shrink-0">ACTIVE</span>'
            : `<button onclick="rollbackPolicyVersion('${escapeHtml(v.version_id)}')" ${isJunior ? 'disabled title="Partner CA sign-off required"' : ''} class="btn-secondary px-2 py-0.5 text-[10px] shrink-0">Rollback</button>`}
        </div>
        <div class="text-[10px] font-mono text-indigo-700 mt-1">${escapeHtml(ovSummary)}</div>
        <div class="text-[10px] text-slate-500 mt-0.5">By ${escapeHtml(v.approver_name || v.approved_by)} (${escapeHtml(v.actor_role || 'partner_ca')})${v.notification_ref ? ' · ' + escapeHtml(v.notification_ref) : ''}</div>
        <div class="text-[9px] font-mono text-slate-400 mt-1 truncate" title="prev_policy_sha256: ${escapeHtml(v.prev_policy_sha256 || '')}\nrecord_sha256: ${escapeHtml(v.record_sha256 || '')}">SHA-256: ${escapeHtml(prevShort)}… → ${escapeHtml(recShort)}…</div>
      </div>`;
  }).join('');
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

document.addEventListener('DOMContentLoaded', () => {
  wireUpload();
  syncTrustControls();
  renderKPIs(state.kpis);
  renderPolicyState();
  updateDemoCards();

  const reconTbody = document.getElementById('recon-tbody');
  if (reconTbody) {
    reconTbody.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-action="inspect-recon-row"]');
      if (!btn) return;
      inspectReconRowInTab1(btn.dataset.invKey || '', btn.dataset.gstin || '');
    });
  }

  const docStage = document.getElementById('doc-stage');
  if (docStage) {
    docStage.addEventListener('click', () => {
      if (state.pinnedField) {
        state.pinnedField = null;
        highlightField(null);
      }
    });
  }

  if (state.recon) {
    renderReconciliation(state.recon);
  }
  const initialAudits = window.__INITIAL_STATE__.audits || [];
  if (initialAudits.length > 0) {
    renderInvoiceAudit(initialAudits[0]);
  }
});

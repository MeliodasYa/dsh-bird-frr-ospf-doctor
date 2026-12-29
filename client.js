/**
 * dsh-bird-frr-ospf-doctor — Browser UI (Apple HIG BIRD & FRR OSPF Doctor Workbench, zero external deps).
 */
window.__ModuleLoader__.load({
  id: "dsh-bird-frr-ospf-doctor",
  factory: (require) => {
    const React = require("react");
    const { useState, useEffect, useCallback } = React;
    const h = React.createElement;

    const PANEL_ID = "dsh-bird-frr-ospf-doctor-panel";
    const SIDE_ID = "dsh-bird-frr-ospf-doctor-side";
    const API_BASE = "/dsh-bird-frr-ospf-doctor/api";
    const STYLE_ID = "dsh-bird-frr-ospf-doctor-style";

    const I18N = {
      "en": {
        "filesScanned": "Files",
        "critical": "Critical",
        "liveAlerts": "Live Alerts",
        "scanning": "Auditing...",
        "title": "BIRD & FRR OSPF Doctor",
        "subtitle": "HMAC-SHA256 Auth · Passive Default · Filtered Import/Export · Explicit Router-ID · BFD Timers",
        "auditTab": "Routing Risks",
        "guardTab": "OSPF Config Gen",
        "hits": "Routing Issues",
        "scanBtn": "Audit BIRD/FRR",
        "genBtn": "Generate OSPF Config",
        "noScan": "Click Audit BIRD/FRR to stop rogue OSPF adjacencies, route leaks, and router-id flaps.",
        "cleanMsg": "Cryptographic OSPF auth, passive-interface default, prefix filters, router-id, and BFD set."
      },
      "zh": {
        "filesScanned": "已扫文件",
        "critical": "高危",
        "liveAlerts": "写入告警",
        "scanning": "正在审计...",
        "title": "BIRD / FRR OSPF 路由诊断",
        "subtitle": "HMAC 加密鉴权 · 默认被动接口 · 显式路由过滤 · 固定 Router-ID · BFD 快速收敛",
        "auditTab": "路由协议隐患",
        "guardTab": "安全 OSPF 生成",
        "hits": "路由隐患",
        "scanBtn": "审计 BIRD / FRR",
        "genBtn": "生成安全 OSPF 配置",
        "noScan": "点击「审计 BIRD / FRR」，防止未授权邻居注入、全量路由泄露与定时抖动。",
        "cleanMsg": "加密 OSPF 认证、默认被动接口、策略过滤、固定 Router-ID 与 BFD 联动均已就位！"
      }
    };

    const CSS = `
.bfo-root { --bfo-bg:#f5f5f7; --bfo-surface:#ffffff; --bfo-glass:rgba(255,255,255,0.78); --bfo-fill:rgba(118,118,128,0.12); --bfo-border:rgba(60,60,67,0.12); --bfo-text:#1d1d1f; --bfo-text-2:rgba(29,29,31,0.68); --bfo-blue:#0071e3; --bfo-green:#248a3d; --bfo-red:#d70015; --bfo-red-tint:rgba(255,59,48,0.14); --bfo-font:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","PingFang SC",sans-serif; --bfo-mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace; font-family:var(--bfo-font); color:var(--bfo-text); background:var(--bfo-bg); height:100%; display:flex; flex-direction:column; overflow:hidden; -webkit-font-smoothing:antialiased; }
html.dark .bfo-root,[data-theme="dark"] .bfo-root,[data-color-mode="dark"] .bfo-root { --bfo-bg:#000000; --bfo-surface:#1c1c1e; --bfo-glass:rgba(28,28,30,0.78); --bfo-fill:rgba(118,118,128,0.24); --bfo-border:rgba(255,255,255,0.12); --bfo-text:#f5f5f7; --bfo-text-2:rgba(245,245,247,0.70); --bfo-blue:#0a84ff; --bfo-green:#30d158; --bfo-red:#ff453a; --bfo-red-tint:rgba(255,69,58,0.18); }
@media (prefers-color-scheme:dark) { .bfo-root { --bfo-bg:#000000; --bfo-surface:#1c1c1e; --bfo-glass:rgba(28,28,30,0.78); --bfo-fill:rgba(118,118,128,0.24); --bfo-border:rgba(255,255,255,0.12); --bfo-text:#f5f5f7; --bfo-text-2:rgba(245,245,247,0.70); --bfo-blue:#0a84ff; --bfo-green:#30d158; --bfo-red:#ff453a; --bfo-red-tint:rgba(255,69,58,0.18); } }
.bfo-num { font-variant-numeric:tabular-nums; }
.bfo-bar { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:12px 16px; background:var(--bfo-glass); backdrop-filter:blur(20px) saturate(180%); border-bottom:1px solid var(--bfo-border); flex-wrap:wrap; }
.bfo-seg { display:inline-flex; padding:2px; gap:2px; background:var(--bfo-fill); border-radius:10px; }
.bfo-seg button { border:0; background:transparent; color:var(--bfo-text-2); font-size:12px; font-weight:500; padding:4px 10px; border-radius:8px; cursor:pointer; }
.bfo-seg button[aria-selected="true"] { background:var(--bfo-surface); color:var(--bfo-text); box-shadow:0 1px 3px rgba(0,0,0,0.12); }
.bfo-btn { border:0; border-radius:9999px; font-size:12px; font-weight:500; padding:6px 13px; cursor:pointer; background:var(--bfo-fill); color:var(--bfo-text); }
.bfo-btn-primary { background:var(--bfo-blue); color:#fff; }
.bfo-body { flex:1; overflow-y:auto; padding:14px 16px; display:flex; flex-direction:column; gap:12px; }
.bfo-bento { display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:10px; }
.bfo-card { background:var(--bfo-surface); border:1px solid var(--bfo-border); border-radius:14px; padding:13px 15px; }
.bfo-kpi-label { font-size:11px; color:var(--bfo-text-2); font-weight:500; }
.bfo-kpi-val { font-size:21px; font-weight:600; letter-spacing:-0.025em; margin-top:3px; }
.bfo-pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:9999px; font-size:11px; font-weight:600; border:1px solid var(--bfo-border); background:var(--bfo-fill); cursor:pointer; }
.bfo-badge { display:inline-flex; align-items:center; padding:2px 8px; border-radius:9999px; font-size:11px; font-weight:600; }
.bfo-area { width:100%; min-height:110px; box-sizing:border-box; background:var(--bfo-fill); border:1px solid transparent; border-radius:10px; padding:9px 11px; color:var(--bfo-text); font-family:var(--bfo-mono); font-size:12px; outline:none; resize:vertical; }
`;

    function ensureStyle() { if (typeof document !== "undefined" && !document.getElementById(STYLE_ID)) { const el = document.createElement("style"); el.id = STYLE_ID; el.textContent = CSS; document.head.appendChild(el); } }
    function GlyphIcon({ size = 18 }) {
      return h("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" },
        h("path", { d: "M5 12L10 6L19 6M5 12L10 18L19 18M10 6L14 12L10 18" })
      );
    }
    async function apiFetch(route, opts = {}) { const res = await fetch(`${API_BASE}${route}`, { headers: { "Content-Type": "application/json", ...(opts.headers || {}) }, ...opts }); return res.json(); }
    class ErrorBoundary extends React.Component {
      constructor(props) { super(props); this.state = { error: null }; }
      static getDerivedStateFromError(error) { return { error }; }
      render() { return this.state.error ? h("div", { className: "bfo-root", style: { padding: 16 } }, String(this.state.error.message || this.state.error)) : this.props.children; }
    }

    function MainPanel({ defaultLang = "zh" }) {
      const [lang, setLang] = useState(defaultLang);
      const t = I18N[lang] || I18N.en;
      const [tab, setTab] = useState("audit");
      const [state, setState] = useState(null);
      const [scan, setScan] = useState(null);
      const [ifaceIn, setIfaceIn] = useState("daemon=bird routerId=192.0.2.1 area=0.0.0.0 iface=eth1 maxPrefix=500");
      const [gRes, setGRes] = useState(null);
      const [busy, setBusy] = useState(false);

      useEffect(() => { ensureStyle(); }, []);
      const refresh = useCallback(async () => { try { const r = await apiFetch("/state"); if (r?.ok) { setState(r); if (r.lastScan) setScan(r.lastScan); } } catch {} }, []);
      useEffect(() => { refresh(); }, [refresh]);

      async function runScan() { setBusy(true); try { const r = await apiFetch("/scan", { method: "POST", body: JSON.stringify({}) }); if (r?.ok) setScan(r); } finally { setBusy(false); } }
      async function genGuard() { setBusy(true); try { setGRes(await apiFetch("/generate", { method: "POST", body: JSON.stringify({ input: ifaceIn }) })); } finally { setBusy(false); } }

      return h("div", { className: "bfo-root" },
        h("div", { className: "bfo-bar" },
          h("div", { style: { display: "flex", alignItems: "center", gap: 10 } }, h(GlyphIcon, { size: 19 }),
            h("div", null, h("div", { style: { fontSize: 14, fontWeight: 600, letterSpacing: "-0.02em" } }, t.title), h("div", { style: { fontSize: 11, color: "var(--bfo-text-2)" } }, t.subtitle))
          ),
          h("div", { style: { display: "flex", alignItems: "center", gap: 8 } },
            h("div", { className: "bfo-seg" },
              h("button", { "aria-selected": tab === "audit", onClick: () => setTab("audit") }, t.auditTab),
              h("button", { "aria-selected": tab === "guard", onClick: () => setTab("guard") }, t.guardTab)
            ),
            h("button", { className: "bfo-btn", onClick: () => setLang(lang === "zh" ? "en" : "zh") }, lang === "zh" ? "EN" : "中文"),
            h("button", { className: "bfo-btn bfo-btn-primary", disabled: busy, onClick: runScan }, busy ? t.scanning : t.scanBtn)
          )
        ),
        h("div", { className: "bfo-body" },
          h("div", { className: "bfo-bento bfo-num" },
            h("div", { className: "bfo-card" }, h("div", { className: "bfo-kpi-label" }, t.filesScanned), h("div", { className: "bfo-kpi-val" }, scan?.filesScanned ?? 0)),
            h("div", { className: "bfo-card" }, h("div", { className: "bfo-kpi-label" }, t.hits), h("div", { className: "bfo-kpi-val", style: { color: (scan?.totalFindings || 0) > 0 ? "var(--bfo-red)" : "var(--bfo-green)" } }, scan?.totalFindings ?? 0)),
            h("div", { className: "bfo-card" }, h("div", { className: "bfo-kpi-label" }, t.critical), h("div", { className: "bfo-kpi-val", style: { color: (scan?.criticalCount || 0) > 0 ? "var(--bfo-red)" : "var(--bfo-text)" } }, scan?.criticalCount ?? 0)),
            h("div", { className: "bfo-card" }, h("div", { className: "bfo-kpi-label" }, t.liveAlerts), h("div", { className: "bfo-kpi-val" }, state?.liveAlerts?.length ?? 0))
          ),
          tab === "audit" && (!scan ? h("div", { className: "bfo-card", style: { color: "var(--bfo-text-2)", fontSize: 13 } }, t.noScan)
            : scan.totalFindings === 0 ? h("div", { className: "bfo-card", style: { color: "var(--bfo-green)", fontSize: 13, fontWeight: 500 } }, t.cleanMsg)
            : h("div", { style: { display: "flex", flexDirection: "column", gap: 8 } },
                ...scan.findings.slice(0, 60).map((f, idx) => h("div", { key: idx, className: "bfo-card" },
                  h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } },
                    h("span", { style: { fontFamily: "var(--bfo-mono)", fontWeight: 600, fontSize: 12.5 } }, `${f.file}:${f.line}:${f.column}`),
                    h("span", { className: "bfo-badge", style: { background: "var(--bfo-red-tint)", color: "var(--bfo-red)" } }, `${f.severity} · ${f.ruleId}`)
                  ),
                  h("div", { style: { fontSize: 12, color: "var(--bfo-text-2)", marginTop: 4 } }, f.message),
                  h("div", { style: { fontSize: 11.5, color: "var(--bfo-green)", marginTop: 4 } }, f.fixHint)
                )))),
          tab === "guard" && h("div", { className: "bfo-card", style: { display: "flex", flexDirection: "column", gap: 10 } },
            h("textarea", { className: "bfo-area", value: ifaceIn, onChange: (e) => setIfaceIn(e.target.value) }),
            h("div", null, h("button", { className: "bfo-btn bfo-btn-primary", disabled: busy, onClick: genGuard }, t.genBtn)),
            gRes && h("pre", { style: { fontFamily: "var(--bfo-mono)", fontSize: 11.5, background: "var(--bfo-fill)", padding: "8px 10px", borderRadius: 10, margin: 0, overflowX: "auto" } }, gRes.code || JSON.stringify(gRes, null, 2))
          )
        )
      );
    }

    function HeaderPill({ onClick }) {
      const [scan, setScan] = useState(null);
      useEffect(() => { ensureStyle(); let a = true; const l = async () => { try { const r = await apiFetch("/state"); if (a && r?.ok) setScan(r.lastScan); } catch {} }; l(); const t = setInterval(l, 15000); return () => { a = false; clearInterval(t); }; }, []);
      const c = scan?.totalFindings ?? 0;
      return h("button", { className: "bfo-pill bfo-num", onClick, title: "Open BIRD & FRR OSPF Doctor" },
        h("span", { style: { width: 7, height: 7, borderRadius: "50%", background: !scan ? "#8e8e93" : c > 0 ? "#ff3b30" : "#34c759", display: "inline-block" } }),
        h("span", null, scan ? `OSPF · ${c} issues` : "OSPF · Ready")
      );
    }

    function apply(ctx) {
      const lang = String(ctx?.locale?.current || (typeof navigator !== "undefined" ? navigator.language : "zh")).toLowerCase().startsWith("zh") ? "zh" : "en";
      const wrap = () => () => h(ErrorBoundary, null, h(MainPanel, { defaultLang: lang }));
      try {
        ctx.slots?.inject?.("main", function* () { yield ctx.slots.register({ name: "main", key: PANEL_ID }, wrap()); });
        ctx.slots?.inject?.("sidebar.panellist", () => ctx.slots.register({ name: "sidebar.panellist", id: PANEL_ID, order: 1263, label: () => "BIRD & FRR OSPF Doctor" }, () => h(GlyphIcon, { size: 18 })));
      } catch {}
      try {
        ctx.effect?.(() => ctx.sidebarRightTabs?.register?.({
          id: SIDE_ID, kind: SIDE_ID, priority: "extension", title: () => "BIRD & FRR OSPF Doctor",
          guide: [{ id: "bfoguide", order: 1253, title: () => "BIRD & FRR OSPF Doctor", description: () => "BIRD & FRRouting OSPF Authentication, Passive-Interface & Route-Filter Auditor" }],
        }), "dsh-bird-frr-ospf-doctor: side tab");
        ctx.slots?.inject?.("sidebar.right.pane.tab", () => ctx.slots.register({ name: "sidebar.right.pane.tab", key: SIDE_ID }, wrap()));
        ctx.slots?.inject?.("conversation.session.header.utilities", () => ctx.slots.register({ name: "conversation.session.header.utilities", id: "dsh-bird-frr-ospf-doctor-hdr", order: 1235 }, () =>
          h(HeaderPill, { onClick: () => ctx.sidebarRight?.open?.({ kind: SIDE_ID }) || ctx.layout?.openPanel?.(PANEL_ID) })
        ));
      } catch {}
    }

    return { apply, inject: ["slots", "locale", "sidebarRightTabs", "sidebarRight", "layout"] };
  },
});

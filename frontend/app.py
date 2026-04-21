import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import json, os, time
from datetime import datetime
from utils import read_live_data

st.set_page_config(
    page_title="IoMT IDS", layout="wide",
    page_icon="🛡️", initial_sidebar_state="collapsed"
)

# ── CSS injection using st.html to avoid markdown rendering ──
st.html("""
<link href="https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=DM+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
[data-testid="stAppViewContainer"]{background:#080d14;color:#d4e1ef;}
[data-testid="stHeader"]{background:#080d14;}
[data-testid="block-container"]{padding:16px 28px 40px;}
#MainMenu,footer{visibility:hidden;}
*{font-family:'DM Sans','Segoe UI',sans-serif;}

.z1{display:flex;align-items:center;justify-content:space-between;
  background:#0d1622;border:1px solid #1b2d40;border-radius:14px;
  padding:18px 28px;margin-bottom:14px;border-top:3px solid;}
.z1.safe{border-top-color:#10d97a;background:linear-gradient(135deg,#071a0f,#0d1622);}
.z1.danger{border-top-color:#ff3d5a;background:linear-gradient(135deg,#1a0710,#0d1622);}
.z1.warn{border-top-color:#f5c800;background:linear-gradient(135deg,#1a150a,#0d1622);}

.z1-left{display:flex;align-items:center;gap:16px;}
.ids-badge{font-family:monospace;font-size:.68rem;color:#4a6480;
  background:#080d14;border:1px solid #1b2d40;padding:5px 12px;border-radius:20px;}

.blink-r{width:14px;height:14px;border-radius:50%;background:#ff3d5a;
  display:inline-block;animation:br .8s infinite;flex-shrink:0;}
.blink-g{width:14px;height:14px;border-radius:50%;background:#10d97a;
  display:inline-block;animation:bg 2s infinite;flex-shrink:0;}
@keyframes br{0%,100%{opacity:1;box-shadow:0 0 10px #ff3d5a}50%{opacity:.15;box-shadow:none}}
@keyframes bg{0%,100%{opacity:1;box-shadow:0 0 8px #10d97a}50%{opacity:.3;box-shadow:none}}

.status-text-g{font-size:1.8rem;font-weight:800;color:#10d97a;letter-spacing:-.02em;}
.status-text-r{font-size:1.8rem;font-weight:800;color:#ff3d5a;letter-spacing:-.02em;}
.status-text-y{font-size:1.8rem;font-weight:800;color:#f5c800;letter-spacing:-.02em;}

.z1-right{text-align:right;}
.live-clock{font-family:monospace;font-size:1.6rem;color:#fff;font-weight:500;}
.session-info{font-size:.7rem;color:#4a6480;font-family:monospace;margin-top:4px;line-height:1.8;}
.session-info span{color:#38b6ff;}

.sc{background:#0d1622;border:1px solid #1b2d40;border-radius:12px;
  padding:13px 15px;position:relative;overflow:hidden;}
.sc::after{content:'';position:absolute;bottom:0;left:0;right:0;height:2px;}
.sc.b::after{background:#38b6ff}.sc.g::after{background:#10d97a}
.sc.r::after{background:#ff3d5a}.sc.y::after{background:#f5c800}.sc.p::after{background:#a78bfa}
.sc-lbl{font-size:.61rem;font-family:monospace;color:#4a6480;letter-spacing:.07em;
  text-transform:uppercase;margin-bottom:4px;}
.sc-val{font-size:1.4rem;font-weight:700;}
.sc-val.b{color:#38b6ff}.sc-val.g{color:#10d97a}.sc-val.r{color:#ff3d5a}
.sc-val.y{color:#f5c800}.sc-val.p{color:#a78bfa}
.sc-sub{font-size:.66rem;color:#4a6480;margin-top:2px;}

.sec{font-size:.63rem;font-family:monospace;color:#4a6480;letter-spacing:.1em;
  text-transform:uppercase;margin:16px 0 8px;display:flex;align-items:center;gap:8px;}
.sec::before{content:'';display:inline-block;width:3px;height:12px;
  background:#10d97a;border-radius:2px;}

.clbl{font-size:.76rem;font-weight:600;color:#d4e1ef;margin:0 0 2px;}
.chint{font-size:.67rem;color:#4a6480;margin:0 0 6px;line-height:1.5;}

.ref-link{font-size:.64rem;color:#38b6ff;margin-top:3px;display:block;}

.sumbox{background:rgba(56,182,255,.06);border:1px solid rgba(56,182,255,.18);
  border-radius:8px;padding:13px 16px;font-size:.82rem;line-height:1.7;color:#d4e1ef;}
.stDownloadButton button{background:#10d97a!important;color:#031209!important;
  font-weight:700!important;border:none!important;border-radius:8px!important;
  padding:8px 20px!important;}
::-webkit-scrollbar{width:4px;height:4px;}
::-webkit-scrollbar-thumb{background:#1b2d40;border-radius:4px;}
</style>
""")

# ── Session state ─────────────────────────────────────────────
def init():
    d = {
        "history":[], "alerts":[], "flow_log":[],
        "total":0, "normal":0, "anomalous":0,
        "high":0, "medium":0, "low":0,
        "devices":{}, "top_src":{},
        "session_start": datetime.now(),
        "last_ts":"",
    }
    for k,v in d.items():
        if k not in st.session_state: st.session_state[k]=v
init()

def pct(a,b): return f"{round(a/b*100,1)}%" if b>0 else "0%"

STAGE_SHORT={"threshold_pass":"Fast Check","fast_check":"Fast Check",
             "deep_analysis":"Deep ML","rule":"Rule Engine"}

def elapsed_str(start_dt):
    diff = datetime.now() - start_dt
    total_sec = int(diff.total_seconds())
    h = total_sec // 3600
    m = (total_sec % 3600) // 60
    s = total_sec % 60
    if h > 0: return f"{h}h {m}m {s}s"
    if m > 0: return f"{m}m {s}s"
    return f"{s}s"

def build_report():
    s   = st.session_state
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    t,n,a = s.total, s.normal, s.anomalous
    devs, alerts = s.devices, s.alerts

    if a == 0:
        summ = (f"Session {s.session_start.strftime('%Y-%m-%d %H:%M:%S')} to {now}: "
                f"{t:,} flows analysed across {len(devs)} device(s). "
                f"All flows normal. No threats detected.")
    else:
        bad = [ip for ip,d in devs.items() if d.get("status","Normal")!="Normal"]
        summ = (f"Session {s.session_start.strftime('%Y-%m-%d %H:%M:%S')} to {now}: "
                f"{t:,} flows analysed across {len(devs)} device(s). "
                f"{a} anomalous flow(s) detected"
                f"{' from: '+', '.join(bad) if bad else ''}. "
                f"{n} flows were normal. Immediate inspection recommended.")

    dr = "".join(
        f"<tr><td style='font-family:monospace;color:#0077cc'>{ip}</td>"
        f"<td>{d.get('flows',0)}</td><td>{d.get('sent',0):,}</td>"
        f"<td>{d.get('received',0):,}</td>"
        f"<td style='color:{'#ff4060' if d.get('status','Normal')!='Normal' else '#00aa55'};"
        f"font-weight:600'>{'⚠️' if d.get('status','Normal')!='Normal' else '✅'} "
        f"{d.get('status','Normal')}</td></tr>"
        for ip,d in devs.items()
    )

    ar = "".join(
        f"<tr><td>{i}</td>"
        f"<td style='font-family:monospace'>{al.get('time','')}</td>"
        f"<td style='font-family:monospace;color:#0077cc'>{al.get('src','')}</td>"
        f"<td style='font-family:monospace'>{al.get('src_port','')}</td>"
        f"<td style='font-family:monospace;color:#0077cc'>{al.get('dst','')}</td>"
        f"<td style='font-family:monospace'>{al.get('dst_port','')}</td>"
        f"<td style='font-family:monospace'>{al.get('protocol','')}</td>"
        f"<td style='color:{'#ff4060' if al.get('severity')=='High' else '#f5a300' if al.get('severity')=='Medium' else '#38b6ff'};"
        f"font-weight:600'>{al.get('severity','')}</td>"
        f"<td>{STAGE_SHORT.get(al.get('stage',''),'—')}</td>"
        f"<td style='font-family:monospace'>{al.get('score','') if al.get('stage')=='deep_analysis' else '—'}</td>"
        f"<td>{al.get('threat_type','—')}</td></tr>"
        for i,al in enumerate(alerts[:100],1)
    ) or '<tr><td colspan="11" style="text-align:center;color:#888;padding:12px">No alerts</td></tr>'

    html = f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>IoMT IDS Report — {now}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',sans-serif;background:#f4f6f9;color:#1a2535;padding:28px}}
.hdr{{background:linear-gradient(135deg,#0d1f3c,#1a3a6b);color:#fff;padding:22px 28px;border-radius:12px;margin-bottom:18px}}
.hdr h1{{font-size:1.35rem;margin-bottom:3px}}.hdr p{{font-size:.78rem;opacity:.7}}
.meta{{display:flex;gap:22px;margin-top:11px;flex-wrap:wrap}}
.mi label{{font-size:.64rem;opacity:.6;text-transform:uppercase;letter-spacing:.05em}}
.mi span{{font-size:.88rem;font-weight:600}}
.sr{{display:grid;grid-template-columns:repeat(4,1fr);gap:11px;margin-bottom:16px}}
.sc{{background:#fff;border-radius:10px;padding:15px;text-align:center;box-shadow:0 2px 8px rgba(0,0,0,.06)}}
.sc .n{{font-size:1.6rem;font-weight:800}}.sc .l{{font-size:.68rem;color:#888;margin-top:3px}}
.sc.gr .n{{color:#00aa55}}.sc.rd .n{{color:#ff4060}}.sc.bl .n{{color:#0077cc}}.sc.or .n{{color:#f5a300}}
.s{{background:#fff;border-radius:10px;padding:18px;margin-bottom:13px;box-shadow:0 2px 8px rgba(0,0,0,.06)}}
.s h2{{font-size:.88rem;font-weight:700;margin-bottom:10px;color:#0d1f3c;border-bottom:2px solid #e8ecf0;padding-bottom:7px}}
table{{width:100%;border-collapse:collapse;font-size:.72rem}}
th{{background:#f0f4f8;padding:7px 9px;text-align:left;font-size:.64rem;text-transform:uppercase;letter-spacing:.04em;color:#555}}
td{{padding:7px 9px;border-bottom:1px solid #f0f0f0}}
.sb{{background:#f0f7ff;border-left:4px solid #0077cc;padding:12px 15px;border-radius:0 8px 8px 0;font-size:.82rem;line-height:1.7}}
.ft{{text-align:center;font-size:.68rem;color:#aaa;margin-top:14px}}
@media print{{body{{background:#fff;padding:12px}}}}
</style></head><body>
<div class="hdr"><h1>🛡️ IoMT IDS — Session Report</h1><p>Complete session security log</p>
<div class="meta">
<div class="mi"><label>Session Start</label><br><span>{s.session_start.strftime('%Y-%m-%d %H:%M:%S')}</span></div>
<div class="mi"><label>Generated</label><br><span>{now}</span></div>
<div class="mi"><label>Devices Seen</label><br><span>{len(devs)}</span></div>
<div class="mi"><label>Total Flows</label><br><span>{t:,}</span></div>
</div></div>
<div class="sr">
<div class="sc bl"><div class="n">{t:,}</div><div class="l">Total Flows</div></div>
<div class="sc gr"><div class="n">{n:,}</div><div class="l">Normal</div></div>
<div class="sc rd"><div class="n">{a:,}</div><div class="l">Anomalous</div></div>
<div class="sc or"><div class="n">{s.high}</div><div class="l">High Severity</div></div>
</div>
<div class="s"><h2>📡 Device Activity</h2>
<table><thead><tr><th>IP Address</th><th>Flows</th><th>Pkts Sent</th><th>Pkts Received</th><th>Status</th></tr></thead>
<tbody>{dr or '<tr><td colspan="5" style="text-align:center;color:#888">No data</td></tr>'}</tbody></table></div>
<div class="s"><h2>⚠️ Alert Log</h2>
<table><thead><tr><th>#</th><th>Time</th><th>Src IP</th><th>Src Port</th><th>Dst IP</th><th>Dst Port</th><th>Protocol</th><th>Severity</th><th>Method</th><th>IF Score</th><th>Threat</th></tr></thead>
<tbody>{ar}</tbody></table></div>
<div class="s"><h2>📋 Summary</h2><div class="sb">{summ}</div></div>
<div class="ft">IoMT Hybrid IDS | Generated {now}</div>
</body></html>"""
    return html

# ── Plotly line chart with fixed rgba colors ──────────────────
def plotly_line(df, col, color, yaxis_title):
    if df.empty or col not in df.columns:
        return None
    r = int(color[1:3],16)
    g = int(color[3:5],16)
    b = int(color[5:7],16)
    fill_color = f"rgba({r},{g},{b},0.1)"

    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=df["time"], y=df[col],
        mode="lines",
        line=dict(color=color, width=2),
        fill="tozeroy", fillcolor=fill_color,
        hovertemplate=f"%{{y:.1f}} {yaxis_title}<extra></extra>"
    ))
    if "is_anom" in df.columns:
        adf = df[df["is_anom"]==1]
        if not adf.empty:
            fig.add_trace(go.Scatter(
                x=adf["time"], y=adf[col],
                mode="markers",
                marker=dict(color="#ff3d5a", size=9, symbol="circle"),
                hovertemplate="⚠️ Anomaly<extra></extra>",
                showlegend=False
            ))
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(t=4,b=4,l=4,r=4), height=200, showlegend=False,
        xaxis=dict(color="#4a6480", gridcolor="#1b2d40",
                   tickfont=dict(family="DM Mono",size=9)),
        yaxis=dict(color="#4a6480", gridcolor="#1b2d40",
                   tickfont=dict(family="DM Mono",size=9),
                   title=dict(text=yaxis_title,font=dict(color="#4a6480",size=9)),
                   rangemode="tozero", automargin=True),
        hovermode="x unified",
    )
    return fig

# ── READ + UPDATE STATE ───────────────────────────────────────
data = read_live_data()

if data is not None:
    ts       = data.get("timestamp","")
    status   = data.get("status", data.get("prediction","Normal"))
    stage    = data.get("detection_stage","threshold_pass")
    severity = data.get("severity","None")
    score    = data.get("score", 0.0)
    threat   = data.get("threat_type","")
    src      = data.get("src_ip","unknown")
    dst      = data.get("dst_ip","unknown")
    src_port = data.get("src_port","0")
    dst_port = data.get("dst_port","0")
    protocol = data.get("protocol","OTHER")
    feats    = data.get("features",{})
    pps_v    = feats.get("packets_per_sec",0)
    bps_v    = feats.get("bytes_per_sec",0)
    is_anom  = status not in ("Normal",)

    if ts != st.session_state.last_ts:
        st.session_state.last_ts = ts
        st.session_state.total  += 1

        if is_anom:
            st.session_state.anomalous += 1
            if severity=="High":     st.session_state.high   += 1
            elif severity=="Medium": st.session_state.medium += 1
            elif severity=="Low":    st.session_state.low    += 1
            st.session_state.alerts.insert(0,{
                "time":ts,"src":src,"dst":dst,
                "src_port":src_port,"dst_port":dst_port,"protocol":protocol,
                "stage":stage,"severity":severity,"score":score,
                "threat_type":threat,"status":status
            })
            if src!="unknown":
                st.session_state.top_src[src] = \
                    st.session_state.top_src.get(src,0)+1
        else:
            st.session_state.normal += 1

        for ip,direction in [(src,"sent"),(dst,"received")]:
            if ip not in st.session_state.devices:
                st.session_state.devices[ip]={"flows":0,"sent":0,"received":0,"status":"Normal"}
            st.session_state.devices[ip]["flows"]   += 1
            st.session_state.devices[ip][direction] += int(feats.get("total_packets",0))
            if is_anom: st.session_state.devices[ip]["status"] = status

        rd = data.get("readable",{})
        st.session_state.flow_log.insert(0,{
            "Timestamp"   : ts,
            "Src IP"      : src,
            "Src Port"    : src_port,
            "Dst IP"      : dst,
            "Dst Port"    : dst_port,
            "Protocol"    : protocol,
            "Packets"     : int(feats.get("total_packets",0)),
            "Data (KB)"   : round(feats.get("total_bytes",0)/1024,2),
            "Speed (pps)" : round(pps_v,1),
            "Result"      : status,
            "Severity"    : severity if is_anom else "—",
            "Detected by" : STAGE_SHORT.get(stage,"—"),
            "IF Score"    : round(score,4) if stage=="deep_analysis" else "—",
        })
        if len(st.session_state.flow_log)>50:
            st.session_state.flow_log=st.session_state.flow_log[:50]

        st.session_state.history.append({
            "time":ts,"status":status,
            "pps":pps_v,"kbps":bps_v/1000,
            "is_anom":1 if is_anom else 0
        })
        if len(st.session_state.history)>80:
            st.session_state.history=st.session_state.history[-80:]

# ── RENDER ────────────────────────────────────────────────────
s        = st.session_state
total    = s.total; normal=s.normal; anom=s.anomalous
hist_df  = pd.DataFrame(s.history)

if data is None:
    ts=status=stage=severity=threat=src=dst=src_port=dst_port=protocol="—"
    pps_v=bps_v=score=0; feats={}; is_anom=False
else:
    ts       = data.get("timestamp","—")
    status   = data.get("status",data.get("prediction","Normal"))
    stage    = data.get("detection_stage","threshold_pass")
    severity = data.get("severity","None")
    score    = data.get("score",0.0)
    threat   = data.get("threat_type","")
    src      = data.get("src_ip","unknown")
    dst      = data.get("dst_ip","unknown")
    src_port = data.get("src_port","0")
    dst_port = data.get("dst_port","0")
    protocol = data.get("protocol","OTHER")
    feats    = data.get("features",{})
    pps_v    = feats.get("packets_per_sec",0)
    bps_v    = feats.get("bytes_per_sec",0)
    is_anom  = status not in ("Normal","—")

# ── HEADER ────────────────────────────────────────────────────
hc1,hc2 = st.columns([5,1])
with hc1:
    st.markdown("### 🛡️ IoMT Intrusion Detection System")
with hc2:
    st.download_button("⬇ Download Report ",
        data=build_report().encode(), mime="text/html",
        file_name=f"IDS_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
        help="Save file → open in Chrome → Ctrl+P → Save as PDF")

st.markdown("<hr style='border-color:#1b2d40;margin:6px 0 10px'>",
            unsafe_allow_html=True)

# ════════════════════════════════════════════════════════
# ZONE 1 — Clean status banner: IDS running | Status | Clock
# ════════════════════════════════════════════════════════
z1_cls = "danger" if is_anom else "warn" if "Alert" in str(status) else "safe"
dot    = "blink-r" if is_anom else "blink-g"

if is_anom:
    status_text_cls = "status-text-r"
    status_display  = "⚠ Anomalous Traffic Detected"
elif "Alert" in str(status):
    status_text_cls = "status-text-y"
    status_display  = "⚠ Rule Alert"
else:
    status_text_cls = "status-text-g"
    status_display  = "✓ Traffic is Normal"

elapsed = elapsed_str(s.session_start)

st.markdown(f"""
<div class="z1 {z1_cls}">
  <div class="z1-left">
    <span class="ids-badge">🛡 IoMT IDS Running</span>
    <span class="{dot}"></span>
    <span class="{status_text_cls}">{status_display}</span>
  </div>
  <div class="z1-right">
    <div class="live-clock" id="lc">{datetime.now().strftime('%H:%M:%S')}</div>
    <div class="session-info">
      Started: <span>{s.session_start.strftime('%H:%M:%S')}</span>
      &nbsp;|&nbsp; Running: <span>{elapsed}</span>
    </div>
  </div>
</div>
<script>
(function(){{
  function tick(){{
    var now=new Date();
    var h=String(now.getHours()).padStart(2,'0');
    var m=String(now.getMinutes()).padStart(2,'0');
    var s=String(now.getSeconds()).padStart(2,'0');
    var el=document.getElementById('lc');
    if(el) el.textContent=h+':'+m+':'+s;
  }}
  setInterval(tick,1000);
}})();
</script>
""", unsafe_allow_html=True)

# ════════════════════════════════════════════════════════
# ZONE 2 — Session summary (counts only, no %)
# ════════════════════════════════════════════════════════
st.markdown("<div class='sec'>Session Summary</div>", unsafe_allow_html=True)
c1,c2,c3,c4,c5 = st.columns(5)

for col, cls, lbl, val, sub in [
    (c1,"b","Total Flows",      str(total),       "analysed this session"),
    (c2,"g","Normal",           str(normal),      "within safe limits"),
    (c3,"r","Anomalous",        str(anom),        "threats detected"),
    (c4,"y","High Severity",    str(s.high),      "critical alerts"),
    (c5,"p","Devices Monitored",str(len(s.devices)),
     f"{sum(1 for d in s.devices.values() if d.get('status','Normal')!='Normal')} flagged"),
]:
    with col:
        st.markdown(f"""<div class="sc {cls}">
          <div class="sc-lbl">{lbl}</div>
          <div class="sc-val {cls}">{val}</div>
          <div class="sc-sub">{sub}</div>
        </div>""", unsafe_allow_html=True)

# ════════════════════════════════════════════════════════
# ZONE 3 — Charts
# ════════════════════════════════════════════════════════
st.markdown("<div class='sec'>Traffic Over Time</div>", unsafe_allow_html=True)

empty_ph = ("<div style='height:200px;display:flex;align-items:center;"
            "justify-content:center;color:#4a6480;background:#0d1622;"
            "border-radius:8px;font-size:.75rem'>⏳ Waiting for data...</div>")

ch1,ch2 = st.columns(2)

with ch1:
    st.markdown(
        "<p class='clbl'>📈 Packet Rate (packets/sec)</p>"
        "<p class='chint'>"
        "Healthy IoMT (MQTT sensors): typically <b style='color:#d4e1ef'>1–50 pps</b> per device. "
        "General Wi-Fi traffic: 50–300 pps. Above 1,000 pps = suspicious. "
        "Red dots mark detected anomalies."
        "</p>",
        unsafe_allow_html=True)
    fig1 = plotly_line(hist_df, "pps", "#10d97a", "pps")
    if fig1: st.plotly_chart(fig1, use_container_width=True, config={"displayModeBar":False})
    else: st.markdown(empty_ph, unsafe_allow_html=True)

with ch2:
    st.markdown(
        "<p class='clbl'>📉 Data Volume (KB/s)</p>"
        "<p class='chint'>"
        "Healthy IoMT sensor: typically <b style='color:#d4e1ef'>0.5–20 KB/s</b>. "
        "MQTT heartbeat packets: ~0.1 KB/s. Above 500 KB/s = suspicious for IoMT. "
        "Red dots mark detected anomalies."
        "</p>",
        unsafe_allow_html=True)
    fig2 = plotly_line(hist_df, "kbps", "#38b6ff", "KB/s")
    if fig2: st.plotly_chart(fig2, use_container_width=True, config={"displayModeBar":False})
    else: st.markdown(empty_ph, unsafe_allow_html=True)

# ── Pie chart — Normal vs Anomalous ──────────────────────────
st.markdown("<p class='clbl' style='margin-top:8px'>🍩 Traffic Classification — Full Session</p>"
            "<p class='chint'>Proportion of normal vs anomalous traffic detected this session.</p>",
            unsafe_allow_html=True)
if total > 0:
    fig_pie = go.Figure(go.Pie(
        labels=["🟢 Normal","🔴 Anomalous"],
        values=[normal, max(anom,0)],
        hole=0.55,
        marker=dict(colors=["#10d97a","#ff3d5a"],
                    line=dict(color="#080d14",width=2)),
        textinfo="label+percent+value",
        textfont=dict(color="#d4e1ef", size=11, family="DM Mono"),
    ))
    fig_pie.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(t=8,b=8,l=8,r=8), showlegend=False, height=220,
    )
    st.plotly_chart(fig_pie, use_container_width=True,
                    config={"displayModeBar":False})
else:
    st.markdown(empty_ph, unsafe_allow_html=True)

# ════════════════════════════════════════════════════════
# FLOW LOG TABLE — with all new columns
# ════════════════════════════════════════════════════════
st.markdown("<div class='sec'>Flow Log</div>", unsafe_allow_html=True)

if s.flow_log:
    log_df = pd.DataFrame(s.flow_log[:30])
    st.dataframe(
        log_df,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Timestamp"   : st.column_config.TextColumn("Timestamp",    width="medium"),
            "Src IP"      : st.column_config.TextColumn("Source IP",    width="medium"),
            "Src Port"    : st.column_config.TextColumn("Src Port",     width="small"),
            "Dst IP"      : st.column_config.TextColumn("Dest IP",      width="medium"),
            "Dst Port"    : st.column_config.TextColumn("Dst Port",     width="small"),
            "Protocol"    : st.column_config.TextColumn("Protocol",     width="small"),
            "Packets"     : st.column_config.NumberColumn("Packets",    format="%d",    width="small"),
            "Data (KB)"   : st.column_config.NumberColumn("Data (KB)",  format="%.2f", width="small"),
            "Speed (pps)" : st.column_config.NumberColumn("Speed",      format="%.1f pps", width="small"),
            "Result"      : st.column_config.TextColumn("Result",       width="small"),
            "Severity"    : st.column_config.TextColumn("Severity",     width="small"),
            "Detected by" : st.column_config.TextColumn("Detected by",  width="small"),
            "IF Score"    : st.column_config.TextColumn("IF Score",     width="small"),
        }
    )
else:
    st.markdown("<div style='color:#4a6480;font-size:.78rem;padding:12px'>"
                "Flow data will appear here as traffic is captured.</div>",
                unsafe_allow_html=True)

# ════════════════════════════════════════════════════════
# TOP SOURCE IPs chart
# ════════════════════════════════════════════════════════
if s.top_src:
    st.markdown("<div class='sec'>Top Suspicious Source IPs</div>",
                unsafe_allow_html=True)
    top = sorted(s.top_src.items(), key=lambda x:x[1], reverse=True)[:8]
    fig_bar = go.Figure(go.Bar(
        x=[x[1] for x in top], y=[x[0] for x in top],
        orientation="h",
        marker=dict(color="#ff3d5a", opacity=0.85),
        text=[x[1] for x in top], textposition="outside",
        textfont=dict(color="#d4e1ef", size=11),
    ))
    fig_bar.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(t=4,b=4,l=4,r=40), height=min(200, len(top)*30+40),
        xaxis=dict(color="#4a6480", gridcolor="#1b2d40",
                   tickfont=dict(family="DM Mono",size=9)),
        yaxis=dict(color="#4a6480", tickfont=dict(family="DM Mono",size=9),
                   automargin=True),
    )
    st.plotly_chart(fig_bar, use_container_width=True,
                    config={"displayModeBar":False})

# ════════════════════════════════════════════════════════
# SUMMARY
# ════════════════════════════════════════════════════════
st.markdown("<div class='sec'>Session Summary</div>", unsafe_allow_html=True)
bad_count = sum(1 for d in s.devices.values()
                if d.get("status","Normal")!="Normal")
st.markdown(
    f'<div class="sumbox">'
    f'<b style="color:#38b6ff">📋 Summary</b><br><br>'
    f'Started: {s.session_start.strftime("%Y-%m-%d %H:%M:%S")}'
    f' &nbsp;|&nbsp; Running: {elapsed_str(s.session_start)}<br>'
    f'Flows: {total:,} total &nbsp;·&nbsp; '
    f'{normal:,} normal &nbsp;·&nbsp; {anom:,} anomalous<br>'
    f'Severity: {s.high} High &nbsp;·&nbsp; '
    f'{s.medium} Medium &nbsp;·&nbsp; {s.low} Low<br>'
    f'Devices: {len(s.devices)} seen &nbsp;·&nbsp; {bad_count} flagged<br><br>'
    f'<span style="font-size:.76rem;color:#4a6480">'
    f'Click <b style="color:#10d97a">⬇ Download Report </b> at the top right '
    f'→ open the downloaded HTML file in Chrome → press Ctrl+P → choose "Save as PDF".'
    f'</span></div>',
    unsafe_allow_html=True)

# ── Developer expander ────────────────────────────────────────
with st.expander("🔧 Developer — Raw feature values"):
    if feats:
        st.dataframe(
            pd.DataFrame(
                [(k, round(v,4) if isinstance(v,float) else v)
                 for k,v in feats.items()],
                columns=["Feature","Value"]
            ),
            use_container_width=True, hide_index=True)
        st.caption(f"Score: {score} | Severity: {severity} | Stage: {stage} | "
                   f"Protocol: {protocol} | Ports: {src_port}→{dst_port}")

# ── Refresh ───────────────────────────────────────────────────
time.sleep(2)
st.rerun()
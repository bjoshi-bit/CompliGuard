# Build the compliance officer's review page

# 1. Receive findings from main, plus where the logs came from
# 2. Write one self-contained HTML file (no internet needed, no raw file contents)
# 3. Show each PCI touch with its evidence, approval status and a decision box
# 4. Keep the recommendation honest: findings are review items, not proof

import html
import os
from datetime import datetime, timezone

from .reporter import _display, _next_step

R1 = "R1-declared-scope-access"

CSS = """
:root{--bg:#f6f4ee;--ink:#10243e;--muted:#5f6b7a;--body:#3c4a5c;--line:#d9d5ca;--teal:#0b6e69;
--red:#9b2c2c;--redbg:#fbeaea;--amber:#8a5a00;--amberbg:#fdf3dc;--tealbg:#e3f1ef;--card:#fff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 "IBM Plex Sans",Arial,sans-serif}
main{max-width:1000px;margin:0 auto;padding:40px 24px 64px}
h1{font:600 34px/1.15 "Source Serif 4",Georgia,serif;margin:4px 0 6px}
h2{font:600 22px/1.2 "Source Serif 4",Georgia,serif;margin:36px 0 12px}
.eyebrow{font-size:13px;font-weight:600;letter-spacing:2px;text-transform:uppercase;color:var(--teal)}
.sub{color:var(--muted);margin:0}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.stat b{display:block;font:600 30px/1.1 "Source Serif 4",Georgia,serif}
.stat span{color:var(--muted);font-size:14px}
.banner{border-radius:12px;padding:16px 18px;border:1px solid;font-weight:600}
.banner small{display:block;font-weight:400;margin-top:4px}
.banner.hold{background:var(--amberbg);border-color:#e3c27a;color:var(--amber)}
.banner.stop{background:var(--redbg);border-color:#e2a9a9;color:var(--red)}
.banner.ok{background:var(--tealbg);border-color:#9ccbc6;color:var(--teal)}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin:12px 0}
.card.needs{border-left:6px solid var(--red)}
.top{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.pill{font-size:12px;font-weight:600;letter-spacing:1px;text-transform:uppercase;border-radius:999px;padding:3px 10px}
.pill.unapproved{background:var(--redbg);color:var(--red)}
.pill.unverified{background:var(--amberbg);color:var(--amber)}
.pill.approved{background:var(--tealbg);color:var(--teal)}
.pill.sev{background:var(--bg);color:var(--ink);border:1px solid var(--line)}
.res{font:600 17px "IBM Plex Mono",Consolas,monospace}
dl{display:grid;grid-template-columns:150px 1fr;gap:4px 14px;margin:12px 0;color:var(--body);font-size:15px}
dt{color:var(--muted)}dd{margin:0;word-break:break-word}
.why{color:var(--body);margin:8px 0}
.next{background:var(--bg);border-radius:8px;padding:8px 12px;font-size:15px;color:var(--body)}
.decide{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}
select,input[type=text]{font:inherit;padding:7px 10px;border:1px solid var(--line);border-radius:8px;background:#fff;color:var(--ink)}
input[type=text]{flex:1;min-width:220px}
button{font:600 15px inherit;font-family:inherit;background:var(--ink);color:#fff;border:0;border-radius:8px;padding:9px 16px;cursor:pointer}
details{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 20px;margin:12px 0}
summary{cursor:pointer;font-weight:600}
.limits{color:var(--muted);font-size:14px}
.limits li{margin:4px 0}
@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}dl{grid-template-columns:1fr}}
@media print{body{background:#fff}.decide button,.noprint{display:none}}
"""

JS = """
(function(){
var KEY='compliguard-decisions:'+location.pathname;
var saved={};try{saved=JSON.parse(localStorage.getItem(KEY)||'{}')}catch(e){}
var cards=[].slice.call(document.querySelectorAll('[data-key]'));
var banner=document.getElementById('banner');
function save(){try{localStorage.setItem(KEY,JSON.stringify(saved))}catch(e){}}
function refresh(){
  var open=0,inv=0,inc=0,cleared=0;
  cards.forEach(function(c){var d=(saved[c.dataset.key]||{}).decision||'';
    if(!d)open++;else if(d==='investigate')inv++;else if(d==='incident')inc++;else cleared++;});
  var cls='ok',head,sub;
  if(!cards.length){head='No PCI touches need a decision in these logs.';
    sub='The officer can attest for this period, subject to the limits at the bottom of this page.';}
  else if(inc){cls='stop';head='Do not attest. '+inc+' touch(es) marked as an incident.';sub='Resolve the incident before signing.';}
  else if(open||inv){cls='hold';head='Hold the attestation. '+(open+inv)+' of '+cards.length+' touches still need a decision.';
    sub=open+' not reviewed, '+inv+' under investigation.';}
  else{head='All '+cards.length+' flagged touches have been reviewed and cleared.';sub='The officer can attest for this period, subject to the limits at the bottom of this page.';}
  banner.className='banner '+cls;banner.innerHTML='';
  var h=document.createElement('span');h.textContent=head;var s=document.createElement('small');s.textContent=sub;
  banner.appendChild(h);banner.appendChild(s);
}
cards.forEach(function(c){
  var k=c.dataset.key,sel=c.querySelector('select'),note=c.querySelector('input');
  var s=saved[k]||{};sel.value=s.decision||'';note.value=s.note||'';
  function upd(){saved[k]={decision:sel.value,note:note.value};save();refresh();}
  sel.addEventListener('change',upd);note.addEventListener('input',upd);
});
document.getElementById('dl').addEventListener('click',function(){
  var rows=[['event','task','resource','approval_status','decision','note']];
  cards.forEach(function(c){var s=saved[c.dataset.key]||{};
    rows.push([c.dataset.key,c.dataset.task,c.dataset.res,c.dataset.status,s.decision||'not reviewed',s.note||'']);});
  var csv=rows.map(function(r){return r.map(function(v){v=String(v);
    if(/^[=+\\-@]/.test(v.trim()))v="'"+v;return '"'+v.replace(/"/g,'""')+'"'}).join(',')}).join('\\n');
  var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));
  a.download='officer-decisions.csv';a.click();
});
refresh();
})();
"""


def _e(value):
    # escape for HTML after removing control characters, so log text cannot inject markup
    return html.escape(_display(value), quote=True)


def _short(path):
    # show log paths relative to where the tool was run, so a personal folder name is not printed
    try:
        rel = os.path.relpath(str(path))
    except ValueError:
        return path
    return path if rel.startswith("..") else rel


def _card(finding, needs_decision):
    status = finding["approval_status"]
    key = f"{finding['session_id']}/{finding['seq']}"
    attrs = ""
    if needs_decision:
        attrs = (f' data-key="{_e(key)}" data-task="{_e(finding["task_id"])}"'
                 f' data-res="{_e(finding["path"])}" data-status="{_e(status)}"')
    ref = finding["approval_ref"] or "None on file"
    decide = ""
    if needs_decision:
        decide = (
            '<div class="decide">'
            '<select aria-label="Decision"><option value="">Choose a decision</option>'
            '<option value="cleared">Cleared: expected and authorized</option>'
            '<option value="investigate">Investigate further</option>'
            '<option value="incident">Treat as an incident</option></select>'
            '<input type="text" placeholder="Note for the evidence file" aria-label="Note"></div>'
        )
    return (
        f'<div class="card{" needs" if needs_decision else ""}"{attrs}>'
        f'<div class="top"><span class="pill {_e(status)}">{_e(status)}</span>'
        f'<span class="pill sev">{_e(finding.get("severity", "unscored"))} risk</span>'
        f'<span class="res">{_e(finding["path"])}</span></div>'
        f'<p class="why">{_e(finding["reason"])}</p>'
        '<dl>'
        f'<dt>Task</dt><dd>{_e(finding["task_id"])}</dd>'
        f'<dt>Tool</dt><dd>{_e(finding["server"])} / {_e(finding["tool_name"])}</dd>'
        f'<dt>Logged outcome</dt><dd>{_e(finding["outcome"])}</dd>'
        f'<dt>Time</dt><dd>{_e(finding["timestamp"])}</dd>'
        f'<dt>Approval</dt><dd>{_e(ref)}</dd>'
        f'<dt>Evidence</dt><dd>{_e(_short(finding["source_file"]))}, line {_e(finding["line"])} '
        f'(event {_e(finding["session_id"])} / seq {_e(finding["seq"])})</dd>'
        '</dl>'
        f'<div class="next"><b>Suggested next step:</b> {_e(_next_step(finding))}</div>'
        f'{decide}</div>'
    )


def write_html(findings, output_path, *, log_paths, event_count, session_count, approvals_used):
    """Write the officer's review page to a new file. Never overwrites an existing file."""
    pci = [f for f in findings if f["rule_id"] == R1]
    others = [f for f in findings if f["rule_id"] != R1]
    needs = [f for f in pci if f["approval_status"] != "approved"]
    approved = [f for f in pci if f["approval_status"] == "approved"]

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sources = ", ".join(_e(_short(p)) for p in log_paths)
    approvals_text = "Approvals file applied" if approvals_used else "No approvals file, so every touch is unverified"

    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        '<title>CompliGuard PCI review</title>',
        f"<style>{CSS}</style></head><body><main>",
        '<div class="eyebrow">CompliGuard · PCI access review</div>',
        '<h1>PCI-scoped agent activity for attestation</h1>',
        f'<p class="sub">Generated {now} from {event_count} logged tool calls in {session_count} session(s). {_e(approvals_text)}.</p>',
        f'<p class="sub">Logs: {sources}</p>',
        '<div class="stats">',
        f'<div class="stat"><b>{len(pci)}</b><span>PCI touches found</span></div>',
        f'<div class="stat"><b>{len(approved)}</b><span>Approved</span></div>',
        f'<div class="stat"><b>{len(needs)}</b><span>Need a decision</span></div>',
        f'<div class="stat"><b>{len(others)}</b><span>Other flags</span></div>',
        '</div>',
        '<div id="banner" class="banner hold" role="status"></div>',
        '<h2>Touches that need a decision</h2>',
    ]
    if needs:
        parts += [_card(f, True) for f in needs]
    else:
        parts.append('<p class="sub">None. Every PCI touch in these logs has an approval on file.</p>')
    parts.append('<p class="noprint"><button id="dl" type="button">Download my decisions as CSV</button></p>')

    parts.append(f'<h2>Approved touches</h2><details><summary>{len(approved)} touch(es) with an approval on file</summary>')
    parts += [_card(f, False) for f in approved] or ['<p class="sub">None.</p>']
    parts.append('</details>')

    parts.append('<h2>Other flags</h2>')
    if others:
        parts.append(f'<details><summary>{len(others)} flag(s) about paths and arguments</summary>')
        for f in others:
            parts.append(
                f'<div class="card"><div class="top"><span class="pill unverified">{_e(f["severity"])}</span>'
                f'<span class="res">{_e(f["rule_id"])}</span></div><p class="why">{_e(f["reason"])}</p>'
                f'<dl><dt>Task</dt><dd>{_e(f["task_id"])}</dd><dt>Tool</dt><dd>{_e(f["server"])} / {_e(f["tool_name"])}</dd>'
                f'<dt>Resource</dt><dd>{_e(f["path"])}</dd>'
                f'<dt>Evidence</dt><dd>{_e(_short(f["source_file"]))}, line {_e(f["line"])}</dd></dl>'
                f'<div class="next"><b>Suggested next step:</b> {_e(_next_step(f))}</div></div>'
            )
        parts.append('</details>')
    else:
        parts.append('<p class="sub">None.</p>')

    parts.append(
        '<h2>What this page can and cannot tell you</h2><ul class="limits">'
        '<li>Findings are review items, not proof of a violation. An empty list means no implemented rule matched, not that the period is compliant.</li>'
        '<li>ADOP logs do not record who acted or who approved. Approval here comes from a separate approvals file, matched by task, so it shows that a task was approved and not who ran it.</li>'
        '<li>Anyone who can edit the approvals file can change the result, so protect it like the logs.</li>'
        '<li>This page never shows file contents. It only reports that a declared PCI resource was touched.</li>'
        '<li>Your decisions are saved only in this browser. Download the CSV to keep them with the attestation.</li></ul>'
    )
    parts.append(f"<script>{JS}</script></main></body></html>")

    with open(output_path, "x", encoding="utf-8", newline="") as output:
        output.write("".join(parts))

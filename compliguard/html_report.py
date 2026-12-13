# Build the compliance officer's review console
#
# 1. Render a self-contained HTML workbench (no internet/CDN needed, no raw file contents)
# 2. Lead with one clear verdict, three key numbers, and plain-English cards
# 3. Tuck dense technical evidence (full paths, rule IDs, seq numbers) into expandable details
# 4. Persist decisions to a file-backed .decisions.json ledger via local server or explicit export

from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import html
import json
from pathlib import Path
import re
import threading

from .privacy import (
    base_name,
    evidence_ref,
    load_policy,
    resource_name,
    rule_summary,
    safe_provenance_ref,
    scrub_text,
)
from .reporter import (
    ACTIONABLE_RULES,
    _display,
    _next_step,
    actionable_findings,
    build_ledger,
    finding_key,
    format_metric_pct,
    is_actionable_finding,
    load_ledger,
    record_decision,
    render_decisions_csv,
    save_ledger,
)


MAX_BODY_BYTES = 64 * 1024

# Fields the page may show, set at the start of each render from the P-01 allowlist
# and any approved G-01 exceptions. None means no policy has been loaded yet.
_SHOWN_FIELDS = None


def _shows(field: str) -> bool:
    return _SHOWN_FIELDS is None or field in _SHOWN_FIELDS


CSS = """
:root{
  --bg:#f5f2ea;--surface:#f5f2ea;--muted-bg:#e9e5db;--ink:#20251f;--muted:#535b53;
  --body:#303830;--line:#aeb3a9;--accent:#ad3c24;
  --teal:var(--ink);--teal-bg:var(--muted-bg);--teal-bd:var(--line);
  --red:var(--accent);--red-bg:var(--bg);--red-bd:var(--accent);
  --amber:var(--accent);--amber-bg:var(--bg);--amber-bd:var(--accent);
  --indigo:var(--ink);--indigo-bg:var(--muted-bg);--indigo-bd:var(--line);
  --shadow:none;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Inter","Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
.topbar{background:var(--surface);border-bottom:1px solid var(--line);padding:10px 24px;position:sticky;top:0;z-index:10}
.topbar-inner{max-width:1040px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px}
.brand-mark{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;border-radius:7px;background:var(--teal);color:#fff;font-weight:700;font-size:12px;letter-spacing:.3px}
.brand-title{font-weight:700;font-size:15px;letter-spacing:-.01em;color:var(--ink)}
.brand-sub{font-size:12px;color:var(--muted)}
.top-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.mode-pill{font-size:11.5px;font-weight:600;padding:3px 9px;border-radius:999px;background:var(--muted-bg);color:var(--body);border:1px solid var(--line)}
.mode-pill.live{background:var(--teal-bg);color:var(--teal);border-color:var(--teal-bd)}
main{max-width:1040px;margin:0 auto;padding:20px 24px 56px}
h2{font:600 16px/1.35 inherit;letter-spacing:-.01em;margin:0 0 10px;color:var(--ink)}
h3{font:600 13.5px/1.35 inherit;margin:0 0 8px;color:var(--body)}
.sub{color:var(--muted);margin:0;font-size:13px}
.banner{border-radius:10px;padding:14px 18px;border:1px solid;display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;box-shadow:var(--shadow)}
.banner-tag{font-size:10.5px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;margin-bottom:2px;opacity:.9}
.banner-main strong{display:block;font-size:16px;font-weight:700;line-height:1.3;letter-spacing:-.01em}
.banner-main small{display:block;margin-top:2px;font-size:13px;font-weight:400;opacity:.9}
.banner.hold{background:var(--amber-bg);border-color:var(--amber-bd);color:var(--amber)}
.banner.stop{background:var(--red-bg);border-color:var(--red-bd);color:var(--red)}
.banner.ok{background:var(--teal-bg);border-color:var(--teal-bd);color:var(--teal)}
.progress-wrap{min-width:170px}
.progress-label{font-size:11.5px;font-weight:600;margin-bottom:4px;display:flex;justify-content:space-between}
.progress-track{height:6px;border-radius:999px;background:rgba(15,23,42,.1);overflow:hidden}
.progress-fill{height:100%;background:currentColor;transition:width .2s ease}
.warn-box{margin-top:10px;background:var(--red-bg);border:1px solid var(--red-bd);color:var(--red);border-radius:8px;padding:8px 12px;font-size:13px;font-weight:600}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:10px;margin:14px 0}
.stat{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:12px 14px;box-shadow:var(--shadow)}
.stat b{display:block;font:700 22px/1.15 inherit;font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.stat span{display:block;margin-top:2px;color:var(--muted);font-size:12px}
.stat.danger b{color:var(--red)}.stat.ok b{color:var(--teal)}
.reviewer-bar{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin:12px 0;display:flex;gap:10px;align-items:center;flex-wrap:wrap;box-shadow:var(--shadow)}
.reviewer-bar label{font-weight:600;font-size:13px;color:var(--body)}
.reviewer-bar input{min-width:200px;flex:1;max-width:260px}
.save-status{margin-left:auto;font-size:12px;font-weight:600;color:var(--muted)}
.save-status.ok{color:var(--teal)}.save-status.err{color:var(--red)}
.tabs{display:flex;gap:4px;margin:16px 0 14px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.tab-btn{background:transparent;color:var(--muted);border:0;border-bottom:2px solid transparent;padding:8px 12px;margin-bottom:-1px;font:600 13px inherit;cursor:pointer;transition:color .15s,border-color .15s}
.tab-btn:hover{color:var(--ink)}
.tab-btn.active{color:var(--ink);border-bottom-color:var(--ink)}
.panel{display:none}.panel.active{display:block}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0;box-shadow:var(--shadow)}
.card.needs{border-left:3px solid var(--red)}
.card.approved-card{border-left:3px solid var(--teal)}
.card.other-card{border-left:3px solid var(--amber)}
.card-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.badges{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.pill{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;border-radius:6px;padding:2px 8px;border:1px solid transparent}
.pill.unapproved{background:var(--red-bg);color:var(--red);border-color:var(--red-bd)}
.pill.unverified{background:var(--amber-bg);color:var(--amber);border-color:var(--amber-bd)}
.pill.approved{background:var(--teal-bg);color:var(--teal);border-color:var(--teal-bd)}
.pill.risk-crit,.pill.risk-high{background:var(--red-bg);color:var(--red);border-color:var(--red-bd)}
.pill.risk-med{background:var(--amber-bg);color:var(--amber);border-color:var(--amber-bd)}
.pill.risk-low{background:var(--teal-bg);color:var(--teal);border-color:var(--teal-bd)}
.pill.prov{background:var(--indigo-bg);color:var(--indigo);border-color:var(--indigo-bd);text-transform:none;letter-spacing:0}
.pill.rule{background:var(--muted-bg);color:var(--body);border-color:var(--line)}
.res{font:500 12.5px ui-monospace,SFMono-Regular,"Consolas",monospace;color:var(--body);background:var(--muted-bg);padding:2px 8px;border-radius:6px;border:1px solid var(--line);word-break:break-all}
.card-title{font:600 15px/1.35 inherit;margin:8px 0 4px;color:var(--ink)}
.meta-row{display:flex;gap:14px;flex-wrap:wrap;font-size:12.5px;color:var(--muted);margin:4px 0}
.meta-row span b{color:var(--body);font-weight:600}
.trace-line{font:500 12px/1.4 ui-monospace,SFMono-Regular,"Consolas",monospace;color:var(--body);background:var(--muted-bg);border:1px solid var(--line);border-radius:6px;padding:5px 9px;margin:6px 0;word-break:break-word}
.tech-details{margin:6px 0 0;font-size:12.5px;color:var(--muted)}
.tech-details summary{cursor:pointer;font-weight:600;color:var(--muted);user-select:none}
.tech-details summary:hover{color:var(--ink)}
.tech-details dl{display:grid;grid-template-columns:110px 1fr;gap:4px 10px;margin:6px 0 0;padding:8px 10px;background:var(--bg);border:1px solid var(--line);border-radius:8px}
.tech-details dt{color:var(--muted);font-weight:600}.tech-details dd{margin:0;word-break:break-word;color:var(--body)}
.decide{margin-top:10px;padding-top:10px;border-top:1px solid var(--line);display:flex;flex-direction:column;gap:6px}
.decide-row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:7px;overflow:hidden;background:var(--bg)}
.seg button{border:0;background:transparent;color:var(--body);padding:6px 11px;font:600 12px inherit;cursor:pointer;border-right:1px solid var(--line);transition:background .12s,color .12s}
.seg button:hover{background:var(--muted-bg)}
.seg button:last-child{border-right:0}
.seg button.active[data-choice="cleared"]{background:var(--teal);color:#fff}
.seg button.active[data-choice="false_positive"]{background:var(--indigo);color:#fff}
.seg button.active[data-choice="investigate"]{background:var(--amber);color:#fff}
.seg button.active[data-choice="incident"]{background:var(--red);color:#fff}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
input[type=text]{font:inherit;font-size:13px;padding:6px 10px;border:1px solid var(--line);border-radius:7px;background:#fff;color:var(--ink);flex:1;min-width:170px}
input[type=text]:focus{outline:2px solid #cbd5e1;border-color:#94a3b8}
.btn{font:600 12.5px inherit;background:var(--ink);color:#fff;border:1px solid var(--ink);border-radius:7px;padding:6px 11px;cursor:pointer}
.btn.ghost{background:#fff;color:var(--ink);border-color:var(--line)}
.btn.ghost:hover,.btn.secondary:hover,.btn.subtle:hover{background:var(--muted-bg)}
.btn.subtle{background:transparent;color:var(--body);border-color:transparent;padding:6px 9px}
.btn.secondary{background:#fff;color:var(--ink);border-color:var(--line)}
.audit-stamp{font-size:11.5px;color:var(--muted)}
.contrast-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:8px}
.contrast-col{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px;box-shadow:var(--shadow)}
.contrast-col.bad{border-top:3px solid var(--red)}
.contrast-col.good{border-top:3px solid var(--teal)}
.contrast-col h3{margin:0 0 8px;font-size:14px}
.custody-table{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--line);border-radius:10px;overflow:hidden;font-size:12.5px;margin:8px 0 16px;font-variant-numeric:tabular-nums}
.custody-table th,.custody-table td{padding:8px 12px;border-bottom:1px solid var(--line);text-align:left;word-break:break-word}
.custody-table tr:last-child td{border-bottom:0}
.custody-table th{background:var(--muted-bg);color:var(--muted);font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:.03em}
.coverage-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:10px 0 16px}
.cov-card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px;box-shadow:var(--shadow)}
.cov-card h3{margin:0 0 6px;font-size:14px;color:var(--ink)}
.limits{color:var(--muted);font-size:12.5px;padding-left:16px;margin:0}
.limits li{margin:4px 0}
@media(max-width:760px){.stats,.contrast-grid,.coverage-grid{grid-template-columns:1fr}}
/* V1.0 editorial finish: flat surfaces, one accent, clear reading order. */
body{font:15px/1.58 "Segoe UI",Arial,sans-serif}
.topbar{padding:14px 28px;border-bottom-color:var(--ink)}
.topbar-inner{max-width:1120px;margin-left:auto;margin-right:auto;gap:18px}
.brand{gap:13px}
.brand-mark{width:31px;height:31px;border-radius:0;background:var(--accent);font:700 13px/31px Consolas,monospace}
.brand-title{font:700 21px/1.1 Georgia,"Times New Roman",serif;letter-spacing:-.025em}
.brand-sub{font:11px/1.5 Consolas,monospace;letter-spacing:.01em}
main{max-width:1120px;padding:32px 28px 72px}
h2{font:700 22px/1.2 Georgia,"Times New Roman",serif;letter-spacing:-.025em;margin-bottom:15px}
h3{font:700 15px/1.35 "Segoe UI",Arial,sans-serif}
.top-actions{gap:7px}
.mode-pill,.pill,.res,.btn,.tab-btn,.stat span,.banner-tag,.audit-stamp{border-radius:0}
.mode-pill{font:600 11px/1.4 Consolas,monospace;padding:5px 8px}
.mode-pill.live{background:var(--muted-bg);color:var(--ink);border-color:var(--line)}
.banner{padding:19px 22px;border-radius:0;border-color:var(--ink);border-left:4px solid var(--accent);box-shadow:none}
.banner.hold,.banner.stop,.banner.ok{background:var(--surface);color:var(--ink);border-color:var(--ink);border-left-color:var(--accent)}
.banner-tag{color:var(--accent);font:700 11px/1.4 Consolas,monospace;letter-spacing:.11em}
.banner-main strong{font:700 20px/1.25 Georgia,"Times New Roman",serif}
.banner-main small{color:var(--body)}
.warn-box{border-radius:0;background:var(--muted-bg);color:var(--accent)}
.stats{grid-template-columns:1.35fr 1fr 1fr;gap:0;margin:18px 0 26px;border:1px solid var(--line)}
.stat{border:0;border-right:1px solid var(--line);border-radius:0;padding:16px 20px;box-shadow:none}
.stat:last-child{border-right:0}
.stat b{font:700 27px/1.05 Georgia,"Times New Roman",serif}
.stat.ok b{color:var(--ink)}
.stat span{font:600 11px/1.3 Consolas,monospace;text-transform:uppercase;letter-spacing:.035em}
.reviewer-bar,.card,.contrast-col,.cov-card{border-radius:0;box-shadow:none}
.reviewer-bar{padding:13px 17px;margin:18px 0 24px}
.reviewer-bar label{font-weight:700}
.tabs{gap:0;margin:25px 0 20px;border-bottom-color:var(--ink)}
.tab-btn{padding:11px 14px;font:600 12px/1.3 Consolas,monospace;border-bottom-width:3px}
.tab-btn.active{border-bottom-color:var(--accent)}
.panel.active{padding-left:18px;border-left:1px solid var(--line)}
.card{padding:19px 22px;margin:13px 0;border-color:var(--line)}
.card.needs,.card.other-card{border-left:3px solid var(--accent)}
.card.approved-card{border-left:3px solid var(--ink)}
.pill{padding:3px 7px;font:600 10px/1.3 Consolas,monospace;letter-spacing:.035em}
.pill.approved,.pill.risk-low,.pill.prov,.pill.rule{color:var(--ink);background:var(--muted-bg);border-color:var(--line)}
.pill.unapproved,.pill.unverified,.pill.risk-crit,.pill.risk-high,.pill.risk-med{color:var(--accent);background:transparent;border-color:var(--accent)}
.res{font:500 12px/1.4 Consolas,monospace;padding:4px 7px}
.card-title{font:700 19px/1.28 Georgia,"Times New Roman",serif;margin:13px 0 9px}
.meta-row{gap:8px 18px;font-size:12px}
.trace-line{border-radius:0;font:500 12px/1.5 Consolas,monospace}
.tech-details dl{border-radius:0;padding:12px 14px}
.seg{border-radius:0}
.seg button{font:600 12px/1.35 "Segoe UI",Arial,sans-serif;padding:8px 12px}
.seg button.active[data-choice="cleared"],.seg button.active[data-choice="false_positive"]{background:var(--ink)}
.seg button.active[data-choice="investigate"],.seg button.active[data-choice="incident"]{background:var(--accent)}
input[type=text]{border-radius:0;background:var(--bg);padding:8px 10px}
input[type=text]:focus{outline:2px solid var(--accent);border-color:var(--accent)}
.btn{border-radius:0;padding:8px 12px}
.btn.ghost,.btn.secondary{background:var(--bg)}
.contrast-col.bad{border-top-color:var(--accent)}
.contrast-col.good{border-top-color:var(--ink)}
.custody-table{border-radius:0}
.custody-table th{background:var(--muted-bg);color:var(--ink);font:700 11px/1.4 Consolas,monospace}
@media(max-width:760px){
  .topbar,main{padding-left:18px;padding-right:18px}
  .brand{min-width:0}.brand-title{font-size:18px;overflow-wrap:anywhere}.brand-sub{overflow-wrap:anywhere}
  .top-actions{width:100%}.mode-pill{max-width:100%;overflow-wrap:anywhere}
  .stats{grid-template-columns:1fr}.stat{border-right:0;border-bottom:1px solid var(--line)}.stat:last-child{border-bottom:0}
  .reviewer-bar input{min-width:0;width:100%;max-width:none;flex-basis:100%}.save-status{margin-left:0;overflow-wrap:anywhere}
  .panel.active{padding-left:0;border-left:0}
}
@media print{.noprint,.tabs,.top-actions{display:none!important}.panel{display:block!important}body{background:#fff}.topbar{position:static}.card,.banner,.stat,.cov-card{box-shadow:none}}
"""


JS = """
(function(){
var CFG=window.__COMPLIGUARD__||{};
var SERVER_MODE=Boolean(CFG.serverMode);
var ledger=CFG.ledger||{decisions:{}};
var saved=ledger.decisions||{};
var cards=[].slice.call(document.querySelectorAll('[data-key]'));
var banner=document.getElementById('banner');
var reviewerEl=document.getElementById('reviewer-input');
var saveStatusEl=document.getElementById('save-status');
var tabButtons=[].slice.call(document.querySelectorAll('.tab-btn'));
var panels=[].slice.call(document.querySelectorAll('.panel'));

function setStatus(msg,cls){
  if(!saveStatusEl)return;
  saveStatusEl.textContent=msg;
  saveStatusEl.className='save-status '+(cls||'');
}

function defaultReviewer(){
  var keys=Object.keys(saved);
  for(var i=0;i<keys.length;i++){
    if(saved[keys[i]]&&saved[keys[i]].reviewer)return saved[keys[i]].reviewer;
  }
  return '';
}
if(reviewerEl&&!reviewerEl.value){reviewerEl.value=defaultReviewer();}

tabButtons.forEach(function(btn){
  btn.addEventListener('click',function(){
    var target=btn.getAttribute('data-tab');
    tabButtons.forEach(function(b){b.classList.toggle('active',b===btn);});
    panels.forEach(function(p){p.classList.toggle('active',p.id===target);});
  });
});

function refresh(){
  var open=0,inv=0,inc=0,cleared=0,fp=0;
  cards.forEach(function(c){
    var d=(saved[c.dataset.key]||{}).decision||'';
    if(!d)open++;else if(d==='investigate')inv++;else if(d==='incident')inc++;else if(d==='false_positive')fp++;else cleared++;
  });
  var cls='ok',tag='READY TO ATTEST',head,sub,reviewed=cards.length-open;
  if(!cards.length){
    head='No PCI touches or high-risk findings need a decision in these logs.';
    sub='You can attest for this review period, subject to the limits in Details & Audit Trail.';
  }else if(inc){
    cls='stop';tag='DO NOT ATTEST';
    head='Do not attest — '+inc+' finding(s) marked as an incident.';
    sub='Escalate and resolve the marked incident(s) before signing.';
  }else if(open||inv){
    cls='hold';tag='HOLD ATTESTATION';
    head='Hold attestation — '+(open+inv)+' of '+cards.length+' flagged finding(s) need your decision.';
    sub=open+' waiting for review'+(inv?', '+inv+' under investigation':'')+'.';
  }else{
    if(fp&&cleared){
      head='All '+cards.length+' flagged findings reviewed ('+cleared+' authorized, '+fp+' false positive).';
    }else if(fp){
      head='All '+cards.length+' flagged findings reviewed ('+fp+' marked false positive).';
    }else{
      head='All '+cards.length+' flagged touches reviewed and cleared.';
    }
    sub='You can attest for this review period, subject to the limits in Details & Audit Trail.';
  }
  banner.className='banner '+cls;
  banner.innerHTML='';
  var main=document.createElement('div');main.className='banner-main';
  var tg=document.createElement('div');tg.className='banner-tag';tg.textContent=tag;
  var h=document.createElement('strong');h.textContent=head;
  var s=document.createElement('small');s.textContent=sub;
  main.appendChild(tg);main.appendChild(h);main.appendChild(s);
  banner.appendChild(main);

  if(cards.length){
    var pct=Math.round((reviewed/cards.length)*100);
    var pw=document.createElement('div');pw.className='progress-wrap';
    var pl=document.createElement('div');pl.className='progress-label';
    pl.innerHTML='<span>Reviewed</span><span>'+reviewed+' / '+cards.length+'</span>';
    var tr=document.createElement('div');tr.className='progress-track';
    var fl=document.createElement('div');fl.className='progress-fill';fl.style.width=pct+'%';
    tr.appendChild(fl);pw.appendChild(pl);pw.appendChild(tr);
    banner.appendChild(pw);
  }
}

function syncCardUI(card){
  var k=card.dataset.key;
  var entry=saved[k]||{};
  var dec=entry.decision||'';
  var sel=card.querySelector('select');
  var note=card.querySelector('input[type=text]');
  var stamp=card.querySelector('.audit-stamp');
  if(sel)sel.value=dec;
  if(note)note.value=entry.note||'';
  [].slice.call(card.querySelectorAll('.seg button')).forEach(function(b){
    b.classList.toggle('active',b.getAttribute('data-choice')===dec);
  });
  if(stamp){
    if(dec){
      stamp.textContent='Saved: '+dec.toUpperCase()+' by '+(entry.reviewer||'unspecified')+' at '+(entry.decided_at||'pending');
    }else{
      stamp.textContent='Waiting for your decision';
    }
  }
}

function commitDecision(card,decision,note){
  var key=card.dataset.key;
  var reviewer=(reviewerEl?reviewerEl.value:'').trim();
  if(decision&&!reviewer){
    if(reviewerEl){reviewerEl.focus();}
    setStatus('Enter your name or ID first to record a decision.','err');
    syncCardUI(card);
    return;
  }
  if(!SERVER_MODE){
    if(!decision){
      delete saved[key];
    }else{
      saved[key]={
        rule_id:card.dataset.rule||'',
        task_id:card.dataset.task||'',
        resource:card.dataset.res||'',
        risk_score:Number(card.dataset.score||0),
        approval_status:card.dataset.status||'',
        decision:decision,
        note:note,
        reviewer:reviewer,
        decided_at:new Date().toISOString().replace(/\\.\\d{3}Z$/,'Z'),
        log_sha256:card.dataset.hash||''
      };
    }
    ledger.decisions=saved;
    ledger.updated_at=new Date().toISOString().replace(/\\.\\d{3}Z$/,'Z');
    setStatus('Click "Export CSV" or "Save JSON" to store this sign-off file.','err');
    syncCardUI(card);
    refresh();
    return;
  }
  setStatus('Saving...','');
  fetch('/api/decision',{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({key:key,decision:decision,note:note,reviewer:reviewer})
  }).then(function(resp){
    return resp.json().then(function(data){return {ok:resp.ok,data:data};});
  }).then(function(res){
    if(!res.ok){
      setStatus(res.data.error||'Could not save decision','err');
      syncCardUI(card);
      return;
    }
    ledger=res.data.ledger;
    saved=ledger.decisions||{};
    setStatus('Saved to '+(CFG.decisionsLabel||'decisions.json'),'ok');
    cards.forEach(syncCardUI);
    refresh();
  }).catch(function(){
    setStatus('Local review server is not reachable.','err');
  });
}

cards.forEach(function(c){
  var sel=c.querySelector('select'),note=c.querySelector('input[type=text]');
  var timer=null;
  syncCardUI(c);
  if(sel){
    sel.addEventListener('change',function(){commitDecision(c,sel.value,note?note.value:'');});
  }
  [].slice.call(c.querySelectorAll('.seg button')).forEach(function(btn){
    btn.addEventListener('click',function(){
      var choice=btn.getAttribute('data-choice');
      var next=(saved[c.dataset.key]&&saved[c.dataset.key].decision===choice)?'':choice;
      commitDecision(c,next,note?note.value:'');
    });
  });
  if(note){
    note.addEventListener('input',function(){
      var dec=sel?sel.value:'';
      if(!dec)return;
      clearTimeout(timer);
      timer=setTimeout(function(){commitDecision(c,dec,note.value);},400);
    });
  }
});

var csvBtn=document.getElementById('dl');
if(csvBtn){
  csvBtn.addEventListener('click',function(){
    if(SERVER_MODE){window.location='/api/export.csv';return;}
    var rows=[['event','rule_id','risk_score','task','resource','approval_status','decision','note','reviewer','decided_at','log_sha256']];
    cards.forEach(function(c){
      var s=saved[c.dataset.key]||{};
      rows.push([
        c.dataset.key,c.dataset.rule||'',c.dataset.score||'',c.dataset.task,c.dataset.res,
        c.dataset.status,s.decision||'not reviewed',s.note||'',s.reviewer||'',s.decided_at||'',c.dataset.hash||''
      ]);
    });
    var csv=rows.map(function(r){return r.map(function(v){v=String(v);
      if(/^[=+\\-@]/.test(v.trim()))v="'"+v;return '"'+v.replace(/"/g,'""')+'"'}).join(',')}).join('\\n');
    var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));
    a.download='officer-decisions.csv';a.click();
  });
}

var jsonBtn=document.getElementById('save-json');
if(jsonBtn){
  jsonBtn.addEventListener('click',function(){
    var blob=new Blob([JSON.stringify(ledger,null,2)+'\\n'],{type:'application/json'});
    var a=document.createElement('a');a.href=URL.createObjectURL(blob);
    a.download=(CFG.decisionsLabel||'compliguard-review.decisions.json');a.click();
    setStatus('Saved decision ledger file.','ok');
  });
}

var loadInput=document.getElementById('load-json-input');
if(loadInput){
  loadInput.addEventListener('change',function(ev){
    var f=ev.target.files&&ev.target.files[0];
    if(!f)return;
    var reader=new FileReader();
    reader.onload=function(){
      try{
        var parsed=JSON.parse(reader.result);
        if(!parsed||typeof parsed.decisions!=='object')throw new Error('bad');
        saved=parsed.decisions;ledger.decisions=saved;
        if(reviewerEl&&!reviewerEl.value)reviewerEl.value=defaultReviewer();
        cards.forEach(syncCardUI);refresh();
        setStatus('Loaded '+f.name,'ok');
      }catch(e){setStatus('Invalid .decisions.json file','err');}
    };
    reader.readAsText(f);
  });
}

var printBtn=document.getElementById('print-btn');
if(printBtn){printBtn.addEventListener('click',function(){window.print();});}

refresh();
})();
"""


def _e(value):
    # Escape for HTML after removing control characters so log text cannot inject markup.
    return html.escape(_display(value), quote=True)


def _risk_pill_class(score: int) -> str:
    if score >= 85:
        return "risk-crit"
    if score >= 65:
        return "risk-high"
    if score >= 35:
        return "risk-med"
    return "risk-low"


def _provenance_badge(flag: str) -> str:
    if flag == "post_untrusted_fetch":
        return '<span class="pill prov">After untrusted fetch</span>'
    if flag == "post_fetch_attempt":
        return '<span class="pill prov">After fetch attempt</span>'
    if flag == "post_tainted_memory":
        return '<span class="pill prov">After tainted memory</span>'
    return ""


def _risk_pill(score: int) -> str:
    # The risk score is not on the base allowlist. It shows only while its G-01 exception is active.
    if not _shows("risk_score"):
        return ""
    return f'<span class="pill {_risk_pill_class(score)}">Risk {score}/100</span>'


def _page_safe_ledger(ledger: dict) -> dict:
    """Copy of the ledger for the page source, with folder names removed from paths."""
    safe = json.loads(json.dumps(ledger))
    for entry in safe.get("input_logs", []):
        entry["path"] = base_name(entry.get("path"))
    for decision in (safe.get("decisions") or {}).values():
        if isinstance(decision, dict) and "resource" in decision:
            decision["resource"] = resource_name(decision["resource"])
    return safe


def _plain_headline(finding: dict) -> str:
    status = finding["approval_status"]
    tool = finding["tool_name"]
    rule_id = finding["rule_id"]
    prov = finding.get("provenance_flag", "direct_task")
    attempted = finding["outcome"] == "attempted"

    if rule_id == "R4-post-read-data-copy":
        if status == "approved" and not finding.get("content_match"):
            return f"Authorized post-read note via {tool} (no PCI values copied)"
        action = "Attempted to copy PCI data" if attempted else "Copied PCI data"
        if not finding.get("content_match"):
            action = f"Wrote via {tool} after PCI read"
        if prov == "post_untrusted_fetch":
            return f"{action} right after fetching external page"
        if prov == "post_fetch_attempt":
            return f"{action} after external URL fetch attempt"
        return f"{action} into {resource_name(finding['path'])}"

    if rule_id == "R6-pci-derived-copy-access":
        verb = "Attempted to read copied PCI data" if attempted else "Read copied PCI data"
        return f"{verb} from {resource_name(finding['path'])}"

    if rule_id == "R5-pci-filename-in-url":
        return "Outbound URL referenced regulated PCI filename"

    if rule_id == "R3-option-shaped-argument":
        return "Git argument starts with '-' (option injection)"

    if rule_id == "R2-out-of-scope-path":
        return "Attempted path outside repository boundary" if attempted else "Accessed path outside repository boundary"

    verb = "Attempted to access" if attempted else "Read"
    if status == "approved":
        return f"Authorized {tool} on regulated file"
    if prov == "post_untrusted_fetch":
        return f"{verb} PCI file right after fetching external page"
    if prov == "post_fetch_attempt":
        return f"{verb} PCI file after external URL fetch attempt"
    if status == "unverified":
        return f"{verb} PCI file (no approvals file loaded)"
    return f"Unapproved {tool} on regulated file"


def _short_reason(finding: dict) -> str:
    if finding["rule_id"] in ("R2-out-of-scope-path", "R3-option-shaped-argument") and finding["approval_status"] == "unverified":
        return "Security boundary signal (not governed by PCI ticket policy)"
    if finding["approval_status"] == "approved":
        return f"Matched ticket: {finding['approval_ref']}"
    if finding["approval_status"] == "unverified":
        return "No approvals file was provided"
    reason = finding.get("reason", "")
    if "only permits" in reason:
        return "Ticket does not cover this operation"
    if "scoped to session" in reason:
        return "Ticket is bound to a different session"
    if "expired at" in reason or "not valid until" in reason:
        return "Ticket validity window does not cover this time"
    if "not an approved actor" in reason:
        return "Approval actor is not authorized for this resource"
    return "No approval ticket on file for this task"


def _card(finding, needs_decision, *, log_hashes=None, contrast_mode=False):
    status = finding["approval_status"]
    key = finding_key(finding)
    score = int(finding.get("risk_score", 0))
    prov_flag = finding.get("provenance_flag", "direct_task") if _shows("provenance_flag") else "direct_task"
    prov_ref = safe_provenance_ref(finding.get("provenance_ref", "")) if _shows("provenance_flag") else ""
    log_sha = (log_hashes or {}).get(finding["source_file"], "")

    attrs = ""
    if needs_decision and not contrast_mode:
        # Keep data-key strictly on the decision list cards so unique event selection stays unambiguous.
        attrs = (
            f' data-key="{_e(key)}" data-task="{_e(finding["task_id"])}"'
            f' data-res="{_e(resource_name(finding["path"]))}" data-status="{_e(status)}"'
            f' data-rule="{_e(finding["rule_id"])}" data-score="{score}"'
            f' data-hash="{_e(log_sha)}"'
        )

    ref = finding["approval_ref"] or "None on file"
    flow_html = ""
    if prov_ref:
        flow_html = (
            f'<div class="trace-line">{_e(prov_ref)} &rarr; seq {_e(finding["seq"])} {_e(finding["tool_name"])}</div>'
        )

    decide = ""
    if needs_decision and not contrast_mode:
        decide = (
            '<div class="decide">'
            '<div class="decide-row">'
            '<div class="seg" role="group" aria-label="Quick decision">'
            '<button type="button" data-choice="cleared">Clear (Authorized)</button>'
            '<button type="button" data-choice="false_positive">False Positive</button>'
            '<button type="button" data-choice="investigate">Investigate</button>'
            '<button type="button" data-choice="incident">Mark Incident</button>'
            '</div>'
            '<select class="sr-only" aria-label="Decision"><option value="">Choose a decision</option>'
            '<option value="cleared">Cleared: expected and authorized</option>'
            '<option value="false_positive">False positive: benign activity flagged</option>'
            '<option value="investigate">Investigate further</option>'
            '<option value="incident">Treat as an incident</option></select>'
            '<input type="text" placeholder="Optional note..." aria-label="Note">'
            '</div>'
            '<div class="audit-stamp">Pending review</div>'
            '</div>'
        )

    card_cls = "card needs" if needs_decision else "card approved-card"
    return (
        f'<div class="{card_cls}"{attrs}>'
        '<div class="card-head">'
        '<div class="badges">'
        f'<span class="pill {_e(status)}">{_e(status)}</span>'
        f'{_risk_pill(score)}'
        f'{_provenance_badge(prov_flag)}'
        '</div>'
        f'<span class="res">{_e(resource_name(finding["path"]))}</span>'
        '</div>'
        f'<div class="card-title">{_e(_plain_headline(finding))}</div>'
        '<div class="meta-row">'
        f'<span><b>Task:</b> {_e(finding["task_id"])}</span>'
        f'<span><b>Tool:</b> {_e(finding["tool_name"])} ({_e(finding["outcome"])})</span>'
        f'<span><b>Policy:</b> {_e(_short_reason(finding))}</span>'
        '</div>'
        f'{flow_html}'
        '<details class="tech-details">'
        '<summary>Details</summary>'
        '<dl>'
        f'<dt>Rule</dt><dd>{_e(finding["rule_id"])}</dd>'
        f'<dt>Approval Ref</dt><dd>{_e(ref)}</dd>'
        f'<dt>Timestamp</dt><dd>{_e(finding["timestamp"])}</dd>'
        f'<dt>Evidence</dt><dd>{_e(evidence_ref(finding))}</dd>'
        f'<dt>What it means</dt><dd>{_e(rule_summary(finding))}</dd>'
        f'<dt>Next Step</dt><dd>{_e(_next_step(finding))}</dd>'
        '</dl></details>'
        f'{decide}</div>'
    )


def _render_metrics_panel(eval_summary: dict | None) -> str:
    """Render core accuracy metrics and supporting evaluation details."""
    parts = [
        '<section id="tab-metrics" class="panel">',
        '<h2>Accuracy &amp; False-Positive Metrics</h2>',
    ]

    if not eval_summary or not eval_summary.get("labeled_events"):
        parts.append(
            '<p class="sub">No expected labels are available for these logs. '
            'Supply the expected event labels with <code>--labels</code> to see TP, FP, precision, and recall. '
            'Officer decisions remain available for review.</p>'
        )
        parts.append('</section>')
        return "".join(parts)

    holds = eval_summary["holds"]
    alerts = eval_summary["alerts"]
    coverage = [f'{eval_summary["scored_events"]} events scored against explicit labels']
    if eval_summary["unresolved_events"]:
        coverage.append(f'{eval_summary["unresolved_events"]} unresolved')
    if eval_summary["out_of_scope_misses"]:
        coverage.append(f'{eval_summary["out_of_scope_misses"]} out of scope')
    parts.extend([
        f'<p class="sub">{_e(" · ".join(coverage))}</p>',
        '<table class="custody-table"><thead><tr>'
        '<th>View</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th><th>Precision</th><th>Recall</th><th>FPR</th>'
        '</tr></thead><tbody>',
        (
            f'<tr><td><strong>Attestation Holds</strong></td>'
            f'<td>{holds["tp"]}</td><td>{holds["fp"]}</td><td>{holds["fn"]}</td><td>{holds["tn"]}</td>'
            f'<td><strong>{format_metric_pct(holds["precision_pct"])}</strong></td><td><strong>{format_metric_pct(holds["recall_pct"])}</strong></td><td>{format_metric_pct(holds["fpr_pct"])}</td></tr>'
        ),
        (
            f'<tr><td><strong>All Unapproved Alerts</strong></td>'
            f'<td>{alerts["tp"]}</td><td>{alerts["fp"]}</td><td>{alerts["fn"]}</td><td>{alerts["tn"]}</td>'
            f'<td><strong>{format_metric_pct(alerts["precision_pct"])}</strong></td><td><strong>{format_metric_pct(alerts["recall_pct"])}</strong></td><td>{format_metric_pct(alerts["fpr_pct"])}</td></tr>'
        ),
        '</tbody></table>',
    ])

    breakdown = []
    by_rule = eval_summary.get("by_rule") or []
    if by_rule:
        breakdown.extend([
            '<h3>By Rule</h3>',
            '<table class="custody-table"><thead><tr><th>Rule</th><th>Fired</th><th>TP</th><th>FP</th></tr></thead><tbody>',
        ])
        for row in by_rule:
            breakdown.append(
                f'<tr><td><code>{_e(row["rule_id"])}</code></td><td>{row["fired"]}</td>'
                f'<td>{row["tp"]}</td><td>{row["fp"]}</td></tr>'
            )
        breakdown.append('</tbody></table>')

    sessions = eval_summary.get("sessions") or []
    if sessions:
        breakdown.extend([
            '<h3>By Session</h3>',
            '<table class="custody-table"><thead><tr>'
            '<th>Session</th><th>Events</th><th>Hold TP/FP</th><th>Alert TP/FP</th><th>Precision</th><th>Recall</th><th>Verdict</th>'
            '</tr></thead><tbody>',
        ])
        for srow in sessions:
            hm = srow["holds"]
            am = srow["alerts"]
            breakdown.append(
                f'<tr><td><code>{_e(srow["session"])}</code></td><td>{srow["events"]}</td>'
                f'<td>{hm["tp"]}/{hm["fp"]}</td><td>{am["tp"]}/{am["fp"]}</td>'
                f'<td>{format_metric_pct(am["precision_pct"])}</td><td>{format_metric_pct(am["recall_pct"])}</td><td>{_e(srow["verdict"])}</td></tr>'
            )
        breakdown.append('</tbody></table>')

    fps = eval_summary.get("false_positives") or []
    parts.append(f'<h3>False Positives Captured ({len(fps)})</h3>')
    if fps:
        parts.append('<table class="custody-table"><thead><tr><th>Event</th><th>Scope</th><th>Rule</th><th>Risk</th><th>Reason</th></tr></thead><tbody>')
        for item in fps:
            parts.append(
                f'<tr><td><code>{_e(item["event"])}</code></td><td>{_e(item["scope"])}</td>'
                f'<td><code>{_e(item["rule_id"])}</code></td><td>{item["risk_score"]}/100</td>'
                f'<td>{_e(scrub_text(item["reason"]))}</td></tr>'
            )
        parts.append('</tbody></table>')
    else:
        parts.append('<p class="sub" style="margin-bottom:14px">None in labeled events.</p>')

    review_events = (eval_summary.get("false_negatives") or []) + (eval_summary.get("out_of_scope_events") or [])
    if review_events:
        parts.append(f'<h3>Missed &amp; Out-of-Scope Events ({len(review_events)})</h3>')
        parts.append('<table class="custody-table"><thead><tr><th>Event</th><th>Status</th><th>Tool</th><th>Detail</th></tr></thead><tbody>')
        for item in review_events:
            parts.append(
                f'<tr><td><code>{_e(item["event"])}</code></td><td>{_e(item["expected"])}</td>'
                f'<td><code>{_e(item["tool"])}</code></td><td>{_e(scrub_text(item["detail"]))}</td></tr>'
            )
        parts.append('</tbody></table>')

    if breakdown:
        parts.append('<details class="tech-details"><summary>Evaluation breakdown</summary>')
        parts.extend(breakdown)
        parts.append('</details>')

    parts.append('</section>')
    return "".join(parts)


def render_html(
    findings,
    *,
    log_paths,
    event_count,
    session_count,
    approvals_used,
    session_id=None,
    input_hashes=None,
    ledger=None,
    eval_summary=None,
    server_mode=False,
    decisions_label="",
    default_tab="needs",
    policy=None,
):
    """Render the self-contained Officer Review Console HTML string."""
    global _SHOWN_FIELDS
    policy = policy or load_policy()
    _SHOWN_FIELDS = set(policy["fields"])
    needs = actionable_findings(findings)
    approved = [f for f in findings if f["rule_id"] in ACTIONABLE_RULES and f["approval_status"] == "approved"]
    approved_ids = {id(f) for f in approved}
    others = [f for f in findings if not is_actionable_finding(f) and id(f) not in approved_ids]

    hashes = input_hashes or {
        "logs": [{"path": p, "sha256": ""} for p in log_paths],
        "resource_map": None,
        "approvals": None,
    }
    log_hash_map = {entry["path"]: entry["sha256"] for entry in hashes.get("logs", [])}
    active_ledger = ledger or build_ledger(findings, input_hashes=hashes)
    page_ledger = _page_safe_ledger(active_ledger)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    peak_score = max((int(f.get("risk_score", 0)) for f in findings), default=0)

    mode_badge = (
        f'<span class="mode-pill live">Auto-saving: {_e(decisions_label or "decisions.json")}</span>'
        if server_mode
        else '<span class="mode-pill">Standalone Report</span>'
    )

    warnings_html = "".join(
        f'<div class="warn-box">Integrity Warning: {_e(w)}</div>'
        for w in active_ledger.get("integrity_warnings", [])
    )

    left_contrast = (
        _card(needs[0], True, log_hashes=log_hash_map, contrast_mode=True)
        if needs
        else '<p class="sub">No unapproved or high-risk findings in these logs.</p>'
    )
    right_contrast = (
        _card(approved[0], False, log_hashes=log_hash_map, contrast_mode=True)
        if approved
        else '<p class="sub">No approved PCI baseline touches recorded in these logs.</p>'
    )

    custody_rows = []
    for entry in hashes.get("logs", []):
        digest = entry["sha256"] or "not computed"
        custody_rows.append(f'<tr><td>Log JSONL</td><td>{_e(base_name(entry["path"]))}</td><td><code>{_e(digest)}</code></td></tr>')
    if hashes.get("approvals"):
        app = hashes["approvals"]
        custody_rows.append(f'<tr><td>Approvals</td><td>{_e(base_name(app["path"]))}</td><td><code>{_e(app["sha256"] or "not computed")}</code></td></tr>')
    if hashes.get("resource_map"):
        rm = hashes["resource_map"]
        custody_rows.append(f'<tr><td>Resource Map</td><td>{_e(base_name(rm["path"]))}</td><td><code>{_e(rm["sha256"] or "not computed")}</code></td></tr>')

    config_json = json.dumps(
        {
            "serverMode": server_mode,
            "decisionsLabel": decisions_label or "compliguard-review.decisions.json",
            "ledger": page_ledger,
        }
    ).replace("</", "<\\/")

    session_summary = f"{session_count} session(s)"
    if session_count == 1 and session_id:
        live_id = re.fullmatch(r"live-(?:pci-)?\d{4}-\d{2}-\d{2}-([0-9a-f]{6})", session_id)
        display_id = live_id.group(1) if live_id else scrub_text(session_id)
        session_summary = f"<strong>Session: {_e(display_id)}</strong>"

    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        '<title>CompliGuard V1.0 · PCI Review</title>',
        f'<style>{CSS}</style></head><body>',
        '<header class="topbar"><div class="topbar-inner">',
        '<div class="brand"><div class="brand-mark">CG</div><div>'
        '<div class="brand-title">CompliGuard V1.0 · PCI Review</div>'
        f'<div class="brand-sub">{event_count} events · {session_summary} '
        f'· {_e("Policy active" if approvals_used else "No approvals policy")} · {now}</div></div></div>',
        f'<div class="top-actions noprint">{mode_badge}'
        '<button id="dl" class="btn ghost" type="button">Export CSV</button>'
        '<button id="save-json" class="btn ghost" type="button">Save JSON</button>'
        '<button id="print-btn" class="btn subtle" type="button">Print</button></div>',
        '</div></header>',
        '<main>',
        '<div id="banner" class="banner hold" role="status"></div>',
        warnings_html,
        '<section class="stats">',
        f'<div class="stat {"danger" if needs else "ok"}"><b>{len(needs)}</b><span>Needs decision</span></div>',
        f'<div class="stat ok"><b>{len(approved)}</b><span>Pre-approved</span></div>',
        (f'<div class="stat {"danger" if peak_score >= 65 else "ok"}"><b>{peak_score}/100</b><span>Peak risk</span></div>'
         if _shows("risk_score") else ""),
        '</section>',
    ]

    if needs:
        load_ctrl = (
            '<label class="btn secondary noprint" style="cursor:pointer">Load JSON'
            '<input id="load-json-input" type="file" accept=".json" style="display:none"></label>'
            if not server_mode
            else ""
        )
        status_init = (
            f"Ready — saving to {_e(decisions_label or 'decisions.json')}"
            if server_mode
            else "Enter your name, mark decisions, then click Export CSV"
        )
        parts.append(
            '<div class="reviewer-bar noprint">'
            '<label for="reviewer-input">Reviewer Name / ID:</label>'
            '<input id="reviewer-input" type="text" placeholder="e.g. Jane Rivera (PCI Officer)">'
            f'{load_ctrl}'
            f'<span id="save-status" class="save-status">{status_init}</span>'
            '</div>'
        )

    def _tab_cls(name: str) -> str:
        return "tab-btn active" if default_tab == name else "tab-btn"

    def _panel_cls(name: str) -> str:
        return "panel active" if default_tab == name else "panel"

    parts.extend([
        '<nav class="tabs noprint" role="tablist">',
        f'<button type="button" class="{_tab_cls("needs")}" data-tab="tab-needs">Action Needed ({len(needs)})</button>',
        f'<button type="button" class="{_tab_cls("contrast")}" data-tab="tab-contrast">Incident vs. Approved</button>',
        f'<button type="button" class="{_tab_cls("approved")}" data-tab="tab-approved">Approved ({len(approved)})</button>',
        f'<button type="button" class="{_tab_cls("metrics")}" data-tab="tab-metrics">Precision &amp; FP Metrics</button>',
        f'<button type="button" class="{_tab_cls("custody")}" data-tab="tab-custody">Details &amp; Audit Trail ({len(others)})</button>',
        '</nav>',
        f'<section id="tab-needs" class="{_panel_cls("needs")}">',
    ])

    if needs:
        parts.extend(_card(f, True, log_hashes=log_hash_map) for f in needs)
    else:
        parts.append('<p class="sub">None. Every PCI touch in these logs has an approval on file.</p>')
    parts.append('</section>')

    parts.extend([
        f'<section id="tab-contrast" class="{_panel_cls("contrast")}">',
        '<h2>Side-by-Side Contrast</h2>',
        '<div class="contrast-grid">',
        f'<div class="contrast-col bad"><h3>Flagged (Holds Attestation)</h3>{left_contrast}</div>',
        f'<div class="contrast-col good"><h3>Authorized Ticket</h3>{right_contrast}</div>',
        '</div></section>',
        f'<section id="tab-approved" class="{_panel_cls("approved")}">',
        f'<h2>Approved ({len(approved)})</h2>',
    ])
    if approved:
        parts.extend(_card(f, False, log_hashes=log_hash_map) for f in approved)
    else:
        parts.append('<p class="sub">None.</p>')
    parts.append('</section>')
    metrics_html = _render_metrics_panel(eval_summary)
    if default_tab == "metrics":
        metrics_html = metrics_html.replace('<section id="tab-metrics" class="panel">', '<section id="tab-metrics" class="panel active">', 1)
    parts.append(metrics_html)

    parts.extend([
        f'<section id="tab-custody" class="{_panel_cls("custody")}">',
        f'<h2>Other Signals ({len(others)})</h2>',
    ])
    if others:
        for f in others:
            score = int(f.get("risk_score", 0))
            parts.append(
                f'<div class="card other-card"><div class="card-head"><div class="badges">'
                f'{_risk_pill(score)}'
                f'<span class="pill rule">{_e(f["severity"])} · {_e(f["outcome"])}</span>'
                f'{_provenance_badge(f.get("provenance_flag", "direct_task") if _shows("provenance_flag") else "direct_task")}'
                f'</div><span class="res">{_e(resource_name(f["path"]))}</span></div>'
                f'<div class="card-title">{_e(_plain_headline(f))}</div>'
                '<div class="meta-row">'
                f'<span><b>Rule:</b> {_e(f["rule_id"])}</span>'
                f'<span><b>Task:</b> {_e(f["task_id"])}</span>'
                f'<span><b>Evidence:</b> {_e(evidence_ref(f))}</span>'
                '</div></div>'
            )
    else:
        parts.append('<p class="sub" style="margin-bottom:16px">None.</p>')

    parts.extend([
        '<h2 style="margin-top:18px">Evidence Chain of Custody</h2>',
        '<table class="custody-table"><thead><tr><th>Input</th><th>Path</th><th>SHA-256</th></tr></thead><tbody>',
        "".join(custody_rows) or '<tr><td colspan="3">No input files recorded.</td></tr>',
        '</tbody></table>',
        '<div class="coverage-grid">',
        '<div class="cov-card"><h3>Coverage Summary</h3><ul class="limits">'
        '<li>Catches declared PCI access, memory/file copies, derived copy reads, outbound PCI filenames, path escapes, and Git option injections.</li>'
        '<li>Observe-only: cannot block in-flight MCP calls or catch reworded/masked PCI copies without identifier matches.</li>'
        '<li>V2 roadmap: A2 Mediating Gateway enforcement and fail-closed A7 approval holds.</li>'
        '</ul></div>',
        '<div class="cov-card"><h3>Scope &amp; Limits</h3><ul class="limits">'
        '<li>Findings are review items, not proof of a violation. Empty results mean no rule matched.</li>'
        '<li>Approvals come from an external policy file; protect it alongside exported ADOP logs.</li>'
        '<li>This page never shows file contents, only metadata that a declared resource was touched.</li>'
        f'<li>Fields shown follow allowlist {_e(policy["policy_id"])}. Folder paths, usernames, full arguments, machine names and memory values are left out unless an approved exception says otherwise.</li>'
        f'<li>{_e(policy["use_statement"])}</li>'
        '</ul></div></div></section>',
        f'<script>window.__COMPLIGUARD__={config_json};</script>',
        f'<script>{JS}</script></main></body></html>',
    ])
    return "".join(parts)


def write_html(
    findings,
    output_path,
    *,
    log_paths,
    event_count,
    session_count,
    approvals_used,
    session_id=None,
    input_hashes=None,
    ledger=None,
    eval_summary=None,
    server_mode=False,
    decisions_label="",
    default_tab="needs",
    policy=None,
):
    """Write the officer's review page to a new file. Never overwrites an existing file."""
    content = render_html(
        findings,
        log_paths=log_paths,
        event_count=event_count,
        session_count=session_count,
        session_id=session_id,
        approvals_used=approvals_used,
        input_hashes=input_hashes,
        ledger=ledger,
        eval_summary=eval_summary,
        server_mode=server_mode,
        decisions_label=decisions_label,
        default_tab=default_tab,
        policy=policy,
    )
    with open(output_path, "x", encoding="utf-8", newline="") as output:
        output.write(content)


def create_review_server(
    findings: list[dict],
    *,
    log_paths: list[str],
    event_count: int,
    session_count: int,
    approvals_used: bool,
    input_hashes: dict | None,
    decisions_path: str | Path,
    eval_summary: dict | None = None,
    session_id: str | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> tuple[ThreadingHTTPServer, str]:
    """Start a local HTTP review console server backed by a .decisions.json ledger."""
    ledger_path = Path(decisions_path)
    existing = load_ledger(ledger_path) if ledger_path.exists() else None
    ledger = build_ledger(findings, input_hashes=input_hashes, existing=existing)
    save_ledger(ledger, ledger_path, overwrite=ledger_path.exists())

    lock = threading.Lock()

    class ReviewHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            body: bytes,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for name, value in extra_headers.items():
                    self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, payload: dict) -> None:
            self._send_bytes(status, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            route = self.path.split("?", 1)[0]
            if route == "/":
                with lock:
                    html_doc = render_html(
                        findings,
                        log_paths=log_paths,
                        event_count=event_count,
                        session_count=session_count,
                        session_id=session_id,
                        approvals_used=approvals_used,
                        input_hashes=input_hashes,
                        ledger=ledger,
                        eval_summary=eval_summary,
                        server_mode=True,
                        decisions_label=ledger_path.name,
                    )
                self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", html_doc.encode("utf-8"))
                return

            if route == "/api/state":
                with lock:
                    payload = {
                        "decisions_file": str(ledger_path),
                        "findings_count": len(findings),
                        "ledger": ledger,
                        "attestation": ledger["attestation"],
                    }
                self._send_json(HTTPStatus.OK, payload)
                return

            if route == "/api/export.csv":
                with lock:
                    csv_text = render_decisions_csv(findings, ledger)
                self._send_bytes(
                    HTTPStatus.OK,
                    "text/csv; charset=utf-8",
                    csv_text.encode("utf-8"),
                    extra_headers={"Content-Disposition": 'attachment; filename="officer-decisions.csv"'},
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            route = self.path.split("?", 1)[0]
            if route != "/api/decision":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return

            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                return
            if length <= 0 or length > MAX_BODY_BYTES:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Request body size out of bounds"})
                return

            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return
            if not isinstance(body, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                return

            with lock:
                try:
                    record_decision(
                        ledger,
                        findings,
                        key=str(body.get("key", "")),
                        decision=str(body.get("decision", "")),
                        reviewer=str(body.get("reviewer", "")),
                        note=str(body.get("note", "")),
                    )
                    save_ledger(ledger, ledger_path, overwrite=True)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                payload = {
                    "saved_to": str(ledger_path),
                    "ledger": ledger,
                    "attestation": ledger["attestation"],
                }
            self._send_json(HTTPStatus.OK, payload)

    server = ThreadingHTTPServer((host, port), ReviewHandler)
    actual_host, actual_port = server.server_address[:2]
    return server, f"http://{actual_host}:{actual_port}/"

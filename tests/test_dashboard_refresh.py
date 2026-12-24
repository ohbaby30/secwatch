"""Run the shipped dashboard scheduler against a deterministic clock and SSE stream."""
from pathlib import Path
import subprocess
import unittest


class DashboardRefreshTest(unittest.TestCase):
    def test_refresh_schedule(self):
        page = Path(__file__).resolve().parents[1] / "secwatch-hub/hub/static/index.html"
        script = r"""
const assert = require("node:assert/strict"), vm = require("node:vm");
const js = require("node:fs").readFileSync(process.argv[1], "utf8").split("<script>")[1].split("</script>")[0];
new vm.Script(js);
let now = 1000000, next = 0, alerts = 0;
const timers = new Map(), handlers = {}, requests = [], stale = [];
const state = {appActive:true, sessionVersion:1, refreshTimer:null, startedAt:{}, autoTimers:{},
  feeds:{summary:"ok",events:"ok"}, sound:true};
function timer(fn, delay, repeat=false) {
  timers.set(++next, {fn, due:now+delay, repeat, delay});
  return next;
}
async function advance(ms) {
  const end = now + ms;
  for (;;) {
    const entry = [...timers].sort((a,b)=>a[1].due-b[1].due)[0];
    if (!entry || entry[1].due > end) break;
    const [id,t] = entry;
    now = t.due;
    if(t.repeat) t.due += t.delay; else timers.delete(id);
    t.fn();
    await new Promise(setImmediate);
  }
  now = end;
}
const ctx = vm.createContext({t:String.raw, lang:"zh", state, document:{hidden:false}, $:()=>({}), Date:{now:()=>now},
  setTimeout:timer, setInterval:(fn,d)=>timer(fn,d,true), clearTimeout:id=>timers.delete(id),
  clearInterval:id=>timers.delete(id), beepAlert:()=>alerts++, updateFeed:(k,v)=>{if(v==="stale") stale.push(k)},
  api:async k=>{requests.push([k,now]);return {}},
  EventSource:class {constructor(){this.readyState=1;} close(){} addEventListener(k,fn){handlers[k]=fn;}}});
for(const name of ["queueFeed","cancelRefreshes","stopPolling","scheduleRefresh","syncVisibility",
                   "connectSSE","createRefresher","refreshAll"]) {
  vm.runInContext(js.match(new RegExp("^  (?:async )?function "+name+"\\([\\s\\S]*?^  }$","m"))[0],ctx);
}
for (const name of ["summary","events"]) {
  ctx[name==="events"?"loadEvents":"loadSummary"]=ctx.createRefresher(()=>name,()=>{state[name+"At"]=now;},undefined,name);
}
ctx.localStorage={v:null,getItem(){return this.v;},setItem(k,v){this.v=v;},removeItem(){this.v=null;}};
vm.runInContext(js.match(/^  const ALERT_TAB_KEY[\s\S]*?^  window\.addEventListener\("storage"/m)[0]
  .replace(/window\.addEventListener\("storage"$/,""),ctx);
const emit=(type,obj={})=>handlers[type]({data:JSON.stringify(obj)});
const count=k=>requests.filter(r=>r[0]===k).length;
(async()=>{
  ctx.connectSSE(); state.sse.onopen(); await ctx.refreshAll(); requests.length=0;
  for(let i=0;i<160;i++){
    emit("heartbeat",{node_id:i%20,ingested:0}); await advance(750);
  }
  assert.equal(count("summary"),8); assert.equal(count("events"),1);
  assert.deepEqual(stale,[]);
  emit("heartbeat",{reordered:true}); await advance(3100);
  assert.equal(count("summary"),9);
  requests.length=0;
  for(let i=0;i<100;i++){emit("event_update"); await advance(100);}
  const times=requests.filter(r=>r[0]==="events").map(r=>r[1]);
  assert.ok(times.length>=3 && times.length<=4);
  assert.ok(times.slice(1).every((v,i)=>v-times[i]>=3000));
  ctx.document.hidden=true;ctx.syncVisibility({type:"visibilitychange"});
  requests.length=0;
  emit("event",{severity:"high",status:"open",notify:true});
  assert.equal(alerts,1);
  for(let i=0;i<600;i++){emit("heartbeat");emit("event_update");await advance(1000);}
  assert.equal(requests.length,0); assert.deepEqual(stale,[]);
  ctx.document.hidden=false;ctx.syncVisibility({type:"visibilitychange"});
  ctx.syncVisibility({type:"pageshow",persisted:true});state.sse.onopen();
  await advance(500);
  assert.equal(count("summary"),1);assert.equal(count("events"),1);
  state.sse.onerror(); state.sse.onopen(); await advance(500);
  assert.equal(count("summary"),2);assert.equal(count("events"),2);
  await advance(66000);
  assert.ok(count("summary")>=3);assert.equal(count("events"),3);
  assert.deepEqual(stale,[]);
  // Safari sleep/wake: ordinary focus when fresh sends 0 extra requests.
  await ctx.refreshAll();
  requests.length=0;
  ctx.syncVisibility({type:"focus"});
  await advance(500);
  assert.equal(requests.length,0);
  // Closed EventSource + long sleep (>60s) wakes cleanly with grace window and reconnect.
  const prevSse = state.sse;
  let closedCount = 0;
  prevSse.readyState = 2;
  prevSse.close = () => { closedCount++; };
  now += 120000;
  requests.length=0;
  ctx.syncVisibility({type:"focus"});
  assert.equal(closedCount,1);
  assert.notEqual(state.sse, prevSse);
  assert.deepEqual(stale,[]);
  await advance(500);
  assert.equal(count("summary"),1);assert.equal(count("events"),1);
  assert.deepEqual(stale,[]);
  // Stuck CONNECTING EventSource (>=15s) is replaced by watchdog.
  const stuckSse = state.sse;
  stuckSse.readyState = 0;
  state.sseReconnectAt = now - 16000;
  await advance(5000);
  assert.notEqual(state.sse, stuckSse);
  // pagehide closes SSE to avoid lingering half-open connections.
  const leavingSse = state.sse;
  let leaveClosed = 0;
  leavingSse.close = () => { leaveClosed++; };
  ctx.syncVisibility({type:"pagehide"});
  assert.equal(leaveClosed, 1);
  assert.equal(state.sse, null);
  emit("event_update");ctx.stopPolling();assert.equal(timers.size,0);
})().catch(e=>{console.error(e);process.exitCode=1});
"""
        result = subprocess.run(["node", "-e", script, str(page)], text=True,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_suspended_self_heal_and_stale_delta_retry(self):
        page = Path(__file__).resolve().parents[1] / "secwatch-hub/hub/static/index.html"
        script = r"""
const fs=require("node:fs"), vm=require("node:vm"), assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];
const state={appActive:true,suspended:true,sessionVersion:1,startedAt:{},autoTimers:{},dashboardBases:{events:{url:"/api/events",revision:"old"}}};
const calls=[];
const rendered=[];
const ctx=vm.createContext({t:String.raw, lang:"zh",
  state,
  document:{hidden:false},
  updateFeed(){},
  fetchDashboard: async (url, feed, bases) => {
    calls.push({url, hasBase: Boolean(bases[feed])});
    if (bases[feed]) throw new Error("需要重新同步看板");
    return {url, revision:"new", data:{events:[{id:1}], total:1}};
  },
  api: async (url) => ({events:[{id:1}], total:1}),
});
vm.runInContext(src.match(/^  function createRefresher\([\s\S]*?^  }$/m)[0], ctx);
(async()=>{
  const loadEvents = ctx.createRefresher(() => "/api/events", d => rendered.push(d), undefined, "events");
  await loadEvents();
  assert.equal(state.suspended, false);
  assert.equal(calls.length, 2);
  assert.deepEqual(calls.map(c => c.hasBase), [true, false]);
  assert.equal(rendered.length, 1);
  assert.equal(state.dashboardBases.events.revision, "new");
})().catch(e=>{console.error(e);process.exitCode=1});
"""
        result = subprocess.run(["node", "-e", script, str(page)], text=True,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_node_toggle_abort_and_drawer_versioning(self):
        page = Path(__file__).resolve().parents[1] / "secwatch-hub/hub/static/index.html"
        script = r"""
const fs=require("node:fs"), vm=require("node:vm"), assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];

// 1. toggleNode updates .active immediately and clears selectedEventIds before refreshAll resolves
const cards = [
  { id: "A", classes: new Set(["active"]), getAttribute(k){ return k==="data-node-id"?this.id:""; }, classList:{ toggle(c,on){ on?cards[0].classes.add(c):cards[0].classes.delete(c); } } },
  { id: "B", classes: new Set(), getAttribute(k){ return k==="data-node-id"?this.id:""; }, classList:{ toggle(c,on){ on?cards[1].classes.add(c):cards[1].classes.delete(c); } } },
];
const els = {
  "nodes-grid": { querySelectorAll: () => cards },
  "f-node": { value: "A" },
  "btn-clear-node": { classList: { toggle(){} } },
  "chk-all": { disabled: false },
  "btn-batch-resolve": { disabled: false },
};
let refreshCalled = 0;
let cleared = false;
const state1 = { selectedNodeId: "A", offset: 50, selectedEventIds: new Set([101]) };
const ctx1 = vm.createContext({t:String.raw, lang:"zh",
  state: state1,
  $: id => els[id],
  clearEventSelection(){ cleared = true; state1.selectedEventIds.clear(); },
  refreshAll(){ refreshCalled++; return new Promise(()=>{}); },
  showToast(){},
});
vm.runInContext(src.match(/^  function syncNodeSelection\([\s\S]*?^  }$/m)[0], ctx1);
vm.runInContext(src.match(/^  function toggleNode\([\s\S]*?^  }$/m)[0], ctx1);
ctx1.toggleNode("B");
assert.equal(state1.selectedNodeId, "B");
assert.equal(cards[0].classes.has("active"), false);
assert.equal(cards[1].classes.has("active"), true);
assert.equal(cleared, true);
assert.equal(state1.selectedEventIds.size, 0);
assert.equal(els["chk-all"].disabled, true);
assert.equal(els["btn-batch-resolve"].disabled, true);
assert.equal(refreshCalled, 1);

// 2. createRefresher aborts previous tagged request on URL change without marking feed error
let target = "/api/dashboard/summary?node_id=A";
const abortedTags = [];
const errors = [];
const rendered = [];
let resolveA, resolveB;
const state2 = { appActive: true, suspended: false, sessionVersion: 1, startedAt: {}, autoTimers: {} };
const ctx2 = vm.createContext({t:String.raw, lang:"zh",
  state: state2,
  document: { hidden: false },
  updateFeed(feed, st){ if (st === "error") errors.push(feed); },
  abortGetsByTag(tag){ abortedTags.push(tag); if (resolveA) resolveA({nodes:[{id:"A"}]}); },
  api(url){
    return new Promise(res => {
      if (url.endsWith("=A")) resolveA = res;
      else resolveB = res;
    });
  },
});
vm.runInContext(src.match(/^  function createRefresher\([\s\S]*?^  }$/m)[0], ctx2);
const loadSummary = ctx2.createRefresher(() => target, d => rendered.push(d.nodes[0].id), () => 0, "summary");

(async () => {
  const p1 = loadSummary();
  target = "/api/dashboard/summary?node_id=B";
  const p2 = loadSummary();
  assert.deepEqual(abortedTags, ["summary"]);
  await new Promise(r => setTimeout(r, 0));
  resolveB({nodes:[{id:"B"}]});
  await Promise.all([p1, p2]);
  assert.deepEqual(rendered, ["B"]);
  assert.deepEqual(errors, []);

  // 3. openDrawer out-of-order response cannot overwrite newer drawer or reopen after closeDrawer
  const dEls = {};
  const d$ = id => (dEls[id] ||= { textContent:"", innerHTML:"", classList:{ add(){ this.hidden=true; }, remove(){ this.hidden=false; }, toggle(c,on){ this.hidden=!!on; } } });
  const resolvers = {};
  const ctx3 = vm.createContext({t:String.raw, lang:"zh",
    state: { currentEvent: null },
    $: d$,
    api: url => new Promise(res => { resolvers[url] = res; }),
    fmtTime: t => String(t||""),
    fmtGeo: () => "",
    esc: s => String(s||""),
    severityLabel: s => s,
    presenceLabel: () => "",
    renderClues(){},
  });
  vm.runInContext(src.match(/^  let drawerVersion = 0;[\s\S]*?^  }$/m)[0], ctx3);
  vm.runInContext(src.match(/^  async function openDrawer\([\s\S]*?^  }$/m)[0], ctx3);
  const d1 = ctx3.openDrawer(1);
  const d2 = ctx3.openDrawer(2);
  resolvers["/api/events/2"]({ event: { id: 2, rule_id: "R2", title: "T2", severity: "high", status: "open", node_id: "n2", ts: 2 } });
  await d2;
  assert.equal(ctx3.state.currentEvent.id, 2);
  resolvers["/api/events/1"]({ event: { id: 1, rule_id: "R1", title: "T1", severity: "high", status: "open", node_id: "n1", ts: 1 } });
  await d1;
  assert.equal(ctx3.state.currentEvent.id, 2);
  const d3 = ctx3.openDrawer(3);
  ctx3.closeDrawer();
  resolvers["/api/events/3"]({ event: { id: 3, rule_id: "R3", title: "T3", severity: "high", status: "open", node_id: "n3", ts: 3 } });
  await d3;
  assert.equal(ctx3.state.currentEvent, null);
  assert.equal(d$("drawer-backdrop").classList.hidden, true);
})().catch(e=>{console.error(e);process.exitCode=1});
"""
        result = subprocess.run(["node", "-e", script, str(page)], text=True,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def run_node(self, script):
        page = Path(__file__).resolve().parents[1] / "secwatch-hub/hub/static/index.html"
        result = subprocess.run(["node", "-e", script, str(page)], text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_dead_connection_retries_reads_once_and_never_repeats_writes(self):
        self.run_node(r"""
const fs=require("node:fs"), vm=require("node:vm"), assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];
const state={sessionVersion:1}, limits=[]; let calls=0, dead=0, status=200;
const ctx=vm.createContext({t:String.raw, lang:"zh", state,FormData,AbortController,showLogin(){},clearTimeout,
  setTimeout:(fn,ms)=>{limits.push(ms);return setTimeout(fn,ms/200);},
  fetch:(url,o)=>{calls++;
    if(calls<=dead) return new Promise((_,no)=>o.signal.addEventListener("abort",()=>no(Object.assign(new Error("signal"),{name:"AbortError"}))));
    return Promise.resolve({status,ok:true,json:async()=>({ok:1})});}});
for(const n of ["api","abortStaleGets"]) vm.runInContext(src.match(new RegExp("^  (?:async )?function "+n+"\\([\\s\\S]*?^  }$","m"))[0],ctx);
const reset=n=>{calls=0;dead=n;limits.length=0;};
(async()=>{
  reset(1); assert.equal((await ctx.api("/r")).ok,1); assert.equal(calls,2); assert.deepEqual(limits,[4000,10000,10000]);
  reset(9); await assert.rejects(ctx.api("/r"),/网络无响应/); assert.equal(calls,2);
  reset(9); await assert.rejects(ctx.api("/w",{method:"POST",body:"{}"}),/可能已生效/); assert.equal(calls,1);
  // A deliberate abort is not a timeout: no retry, and callers can still recognise it.
  reset(9); const p=ctx.api("/r"); ctx.abortStaleGets(0);
  await assert.rejects(p,e=>e.name==="AbortError"&&/重试/.test(e.message)); assert.equal(calls,1);
  // Do not resend for a session that has ended.
  reset(9); const q=ctx.api("/r"); state.sessionVersion++; await assert.rejects(q); assert.equal(calls,1);
  assert.equal(ctx.api._active.size,0);
})().catch(e=>{console.error(e);process.exitCode=1});
""")

    def test_hidden_tabs_release_streams_but_one_keeps_alerts(self):
        self.run_node(r"""
const fs=require("node:fs"), vm=require("node:vm"), assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];
const block=src.match(/^  const ALERT_TAB_KEY[\s\S]*?^  window\.addEventListener\("storage"/m)[0].replace(/window\.addEventListener\("storage"$/,"");
let stored=null; const tabs=[];
function write(from,v){ if(v===stored) return; stored=v; for(const t of tabs) if(t!==from) t.ctx.onAlertTabChange({key:"secwatch_alert_tab",newValue:v}); }
function tab(sound){
  const t={pending:[],opened:0};
  t.state={appActive:true,suspended:false,sound,sse:{readyState:1,close(){}},sseLastAt:Date.now(),summaryAt:Date.now()};
  t.ctx=vm.createContext({t:String.raw, lang:"zh", state:t.state,document:{hidden:false},Date,Math,cancelRefreshes(){},scheduleRefresh(){},abortStaleGets(){},
    $:()=>null,setTimeout:(f,ms)=>{t.pending.push([f,ms]);return 1;},clearTimeout:()=>{t.pending.length=0;},
    connectSSE(){t.opened++;t.state.sse={readyState:1,close(){}};},
    localStorage:{getItem:()=>stored,setItem:(k,v)=>write(t,v),removeItem:()=>write(t,null)}});
  vm.runInContext(block,t.ctx);
  vm.runInContext(src.match(/^  function syncVisibility\([\s\S]*?^  }$/m)[0],t.ctx);
  t.hide=()=>{t.ctx.document.hidden=true;t.ctx.syncVisibility({type:"visibilitychange"});};
  t.show=()=>{t.ctx.document.hidden=false;t.ctx.syncVisibility({type:"visibilitychange"});};
  t.leave=()=>{t.ctx.document.hidden=true;t.ctx.syncVisibility({type:"pagehide"});};
  t.fire=()=>{for(const [f] of t.pending.splice(0)) f();};
  tabs.push(t); return t;
}
const quiet=tab(false);
quiet.hide(); assert.ok(quiet.state.sse); assert.equal(quiet.pending[0][1],20000);
quiet.show(); assert.equal(quiet.pending.length,0); assert.ok(quiet.state.sse); assert.equal(quiet.opened,0);
quiet.hide(); quiet.fire(); assert.equal(quiet.state.sse,null);
quiet.show(); assert.equal(quiet.opened,1);
const a=tab(true), b=tab(true);
a.hide(); a.fire(); assert.ok(a.state.sse);
b.hide(); b.fire(); assert.ok(b.state.sse); assert.equal(a.state.sse,null);
b.leave(); tabs.splice(tabs.indexOf(b),1);
assert.equal(a.opened,1); assert.ok(a.state.sse);
""")

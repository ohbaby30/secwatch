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
                   "connectSSE","claimStream","openStream","createRefresher","refreshAll"]) {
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
  // Hidden reminder owner recovers even without a visible page or new feed loads.
  state.sound=true;ctx.document.hidden=true;ctx.syncVisibility({type:"visibilitychange"});
  requests.length=0;
  const failed=state.sse;failed.readyState=2;
  await advance(10000);assert.notEqual(state.sse,failed);assert.ok(state.sse);
  const silent=state.sse;await advance(100000);assert.notEqual(state.sse,silent);
  const offline=state.sse;ctx.syncVisibility({type:"online"});
  assert.notEqual(state.sse,offline);assert.ok(state.sse);
  const oldAlerts=alerts;
  emit("event",{severity:"critical",status:"open",notify:true});
  assert.equal(alerts,oldAlerts+1);assert.equal(requests.length,0);
  ctx.localStorage.v="other";ctx.releaseHiddenStream();
  ctx.syncVisibility({type:"online"});await advance(100000);
  assert.equal(state.sse,null);assert.equal(ctx.localStorage.v,"other");assert.equal(requests.length,0);
  ctx.document.hidden=false;ctx.syncVisibility({type:"visibilitychange"});await advance(500);
  // pagehide closes SSE to avoid lingering half-open connections.
  const leavingSse = state.sse;
  let leaveClosed = 0;
  leavingSse.close = () => { leaveClosed++; };
  ctx.syncVisibility({type:"pagehide"});
  assert.equal(leaveClosed, 1);
  assert.equal(state.sse, null);
  emit("event_update");ctx.stopPolling();assert.equal(timers.size,0);
  // A tab opened hidden never sees an initial visibilitychange.
  ctx.document.hidden=true;state.sound=false;state.suspended=true;ctx.connectSSE();
  assert.equal(state.sse,null);
  ctx.document.hidden=false;await advance(5500);
  assert.ok(state.sse);assert.equal(state.suspended,false);
  const stream=state.sse;
  // Three days on a quiet system with only server pings. No reconnect storm.
  for(let i=0;i<72*360;i++){
    emit("ping");await advance(10000);
    assert.equal(state.sse,stream);
    assert.ok(timers.size<=3);
  }
  assert.ok(now-state.summaryAt<45000);assert.ok(now-state.eventsAt<90000);
  ctx.stopPolling();assert.equal(timers.size,0);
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
  // Transport ignores abort, even after receiving headers. The UI must still settle.
  reset(0); ctx.fetch=async()=>{calls++;return {ok:true,status:200,json:()=>new Promise(()=>{})}};
  await assert.rejects(ctx.api("/w",{method:"POST"}),/可能已生效/);
  assert.equal(calls,1);
  ctx.fetch=()=>{calls++;return new Promise(()=>{})};
  await assert.rejects(ctx.api("/r"),/网络无响应/);
  assert.equal(calls,3);assert.equal(ctx.api._active.size,0);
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

    def test_uncertain_batch_never_replays_and_does_not_mutate_new_session(self):
        self.run_node(r"""
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];
const state={sessionVersion:1,selectedEventIds:new Set([1,2,3])};
let posts=0,reads=0,notices=[],refreshes=0;
const ctx=vm.createContext({state,t:String.raw,syncEventSelection(){},
  showToast:v=>notices.push(v),scheduleRefresh:()=>refreshes++,
  api:async(url,opts)=>{
    if(opts?.method==="POST"){
      posts++;assert.equal(JSON.parse(opts.body).expected_status,"open");throw Error("timeout");
    }
    assert.equal(url,"/api/events/statuses?ids=1,2,3");
    if(++reads===1)throw Error("offline");
    return {statuses:{1:"resolved",2:"open",3:"ignored"}};
  }});
for(const name of ["resolveBatch","verifyBatch"]){
  vm.runInContext(src.match(new RegExp("^  async function "+name+"\\([\\s\\S]*?^  }$","m"))[0],ctx);
}
(async()=>{
  const first=ctx.resolveBatch([1,2,3],true);
  await ctx.resolveBatch([1,2,3],true);
  await first;
  assert.equal(state.batchSaving,false);
  assert.ok(state.uncertainBatch);assert.match(notices[0],/勿重复/);
  await ctx.resolveBatch([1,2,3],true);
  assert.equal(posts,1);assert.equal(reads,2);assert.equal(refreshes,2);
  assert.deepEqual([...state.selectedEventIds],[2]);
  assert.equal(state.uncertainBatch,null);
  ctx.api=async()=>{state.sessionVersion++;state.batchSaving=10;return {updated:1}};
  await ctx.resolveBatch([2],true);
  assert.deepEqual([...state.selectedEventIds],[2]);assert.equal(state.batchSaving,10);
})().catch(e=>{console.error(e);process.exitCode=1});
""")

    def test_stream_slots_reserve_capacity_and_release_on_close(self):
        self.run_node(r"""
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];
const locks=new Set(),tick=()=>new Promise(setImmediate);
const navigator={locks:{async request(key,opts,callback){
  assert.equal(opts.ifAvailable,true);
  if(locks.has(key))return callback(null);
  locks.add(key);
  try{return await callback({name:key})}finally{locks.delete(key)}
}}};
function tab(sound=false){
  const state={appActive:true,sessionVersion:1,sound,pollTimer:1};
  const ctx=vm.createContext({state,navigator,t:String.raw,document:{hidden:false},$:()=>({}),
    EventSource:class {addEventListener(){} close(){}},scheduleRefresh(){state.synced=true}});
  ctx.alertTab=()=>null;ctx.alertTabId="tab";ctx.releaseHiddenStream=()=>{};
  for(const name of ["claimStream","openStream","connectSSE","syncAlertStream"]){
    vm.runInContext(src.match(new RegExp("^  (?:async )?function "+name+"\\([\\s\\S]*?^  }$","m"))[0],ctx);
  }
  ctx.claimStream();
  return ctx;
}
(async()=>{
  const tabs=Array.from({length:8},()=>tab());
  await tick();assert.equal(locks.size,3);
  assert.equal(tabs.filter(t=>t.state.pollOnly).length,5);
  const alert=tab(true);await tick();assert.ok(alert.state.sse);assert.equal(locks.size,4);
  const a=tabs.find(t=>t.state.sse),b=tabs.find(t=>t.state.pollOnly);
  // Force synchronous reconnect before the old lock's async finally runs.
  for(let i=0;i<10;i++){
    alert.connectSSE();a.connectSSE();await tick();
    assert.equal(alert.state.streamSlot,3);assert.equal(a.state.streamSlot,0);
    assert.equal(alert.state.pollOnly,false);assert.equal(a.state.pollOnly,false);
    assert.equal(locks.size,4);
  }
  alert.state.notifyPerm=true;alert.state.sound=false;alert.syncAlertStream();
  assert.equal(alert.state.streamSlot,3);
  alert.state.notifyPerm=false;alert.syncAlertStream();await tick();
  assert.equal(locks.size,3);assert.equal(alert.state.pollOnly,true);
  b.state.sound=true;b.syncAlertStream();await tick();assert.equal(b.state.streamSlot,3);
  b.state.sound=false;b.syncAlertStream();await tick();assert.equal(locks.size,3);
  a.state.sse.close();a.state.sse=null;await tick();
  b.claimStream();await tick();assert.ok(b.state.sse);b.state.sse.onopen();assert.ok(b.state.synced);
  for(const t of [...tabs,alert])t.state.sse?.close();
  await tick();assert.equal(locks.size,0);
})().catch(e=>{console.error(e);process.exitCode=1});
""")

    def test_boot_retries_are_bounded_and_do_not_override_login(self):
        self.run_node(r"""
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];
const attempts=[],timers=[],state={appActive:false};
let hidden=false,login=false,retry=false,online;
const ctx=vm.createContext({state,document:{body:{},addEventListener(){}},
  window:{addEventListener(k,f){if(k==="online")online=f}},
  $:id=>({classList:{contains:()=>hidden,remove(){if(id==="boot-retry")retry=true}}}),
  clearTimeout(){},setTimeout(fn,ms){timers.push({fn,ms})},
  showLogin(){login=true},async resumeSession(opts){attempts.push(opts.prefetch);throw Error("503")}});
vm.runInContext(src.slice(src.indexOf("  let bootBusy"),src.lastIndexOf("})();")),ctx);
(async()=>{
  await new Promise(setImmediate);
  assert.ok(retry);assert.equal(login,false);
  for(const ms of [1500,4000,10000]){
    const timer=timers.shift();assert.equal(timer.ms,ms);await timer.fn();
  }
  assert.equal(timers.length,0);assert.deepEqual(attempts,[true,false,false,false]);
  ctx.resumeSession=async()=>{hidden=true;login=true;throw Error("401")};
  await online();assert.equal(timers.length,0);
  let resumed=false;ctx.resumeSession=async()=>{resumed=true};
  await online();assert.equal(resumed,false);assert.equal(timers.length,0);
})().catch(e=>{console.error(e);process.exitCode=1});
""")

    def test_polling_focus_does_not_abort_or_redraw_fresh_views(self):
        self.run_node(r"""
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];
const state={appActive:true,pollOnly:true,sse:null,summaryAt:Date.now(),sseReconnectAt:Date.now()-5000,
  trafficOpen:true,currentEvent:{id:1},dashboardBases:{events:1}};
const calls=[],ctx=vm.createContext({state,document:{hidden:false},clearTimeout,drawerBusy:false,
  $:()=>({classList:{contains:()=>false}}),getActiveModalTab:()=>"nodes"});
for(const name of ["abortGetsByTag","openTraffic","openDrawer","loadModalTab","connectSSE","scheduleRefresh"]){
  ctx[name]=async()=>calls.push(name);
}
vm.runInContext(src.match(/^  function syncVisibility\([\s\S]*?^  }$/m)[0],ctx);
ctx.syncVisibility({type:"focus"});
assert.deepEqual(calls,[]);assert.equal(state.dashboardBases.events,1);
ctx.syncVisibility({type:"online"});
assert.deepEqual(calls,["abortGetsByTag","abortGetsByTag","openTraffic","connectSSE","scheduleRefresh","openDrawer","loadModalTab"]);
""")

    def test_batch_retry_is_explicit_even_when_empty_or_selection_changes(self):
        self.run_node(r"""
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];
const state={selectedEventIds:new Set([1,2,3]),sessionVersion:5};
const els={},$=id=>els[id]??={classList:{toggle(){}},addEventListener(k,fn){this[k]=fn}};
let offline=true,writes=0,reads=0;
const ctx=vm.createContext({state,$,document:{querySelectorAll:()=>[]},window:{confirm(){assert.fail("unexpected confirm")}},
  t:String.raw,scheduleRefresh(){},showToast(){},api:async(url,opts)=>{
    if(opts){writes++;assert.equal(JSON.parse(opts.body).expected_status,undefined);throw Error("timeout")}
    reads++;if(offline)throw Error("offline");
    return {statuses:{1:"ignored",2:"resolved",3:"open"}};
  }});
vm.runInContext(src.slice(src.indexOf("  function syncEventSelection()"),src.indexOf('  $("btn-close-drawer").addEventListener')),ctx);
const classic=$("btn-batch-resolve"),focus=$("fx-batch-resolve");
(async()=>{
  $("f-status").value="ignored";await classic.click();
  for(const button of [classic,focus])assert.match(button.textContent,/重新核对上批（3）/);
  $("btn-clear-selection").click();assert.equal(classic.disabled,false);
  ctx.syncNodeSelection=()=>{};
  ctx.refreshAll=async()=>{throw Error("offline")};
  for(const name of ["clearEventSelection","toggleNode"]){
    vm.runInContext(src.match(new RegExp("^  function "+name+"\\([\\s\\S]*?^  }$","m"))[0],ctx);
  }
  ctx.toggleNode("other");await new Promise(setImmediate);
  assert.equal(classic.disabled,false,"offline node switch must preserve read-back");
  assert.equal($("chk-all").disabled,true);
  await classic.click();assert.equal(writes,1);assert.equal(reads,2);
  state.selectedEventIds=new Set([1,2,3,7]);$("f-status").value="open";offline=false;
  await focus.click();assert.equal(writes,1);assert.equal(reads,3);
  assert.deepEqual([...state.selectedEventIds],[1,3,7]);assert.equal(state.uncertainBatch,null);
  assert.equal(focus.textContent,"本页批量已处理");
  state.uncertainBatch={ids:[1],onlyOpen:true};state.selectedEventIds.clear();
  ctx.syncEventSelection();await focus.click();assert.equal(reads,4);assert.equal(writes,1);
  assert.equal(classic.disabled,true);assert.equal(state.uncertainBatch,null);
})().catch(e=>{console.error(e);process.exitCode=1});
""")

    def test_traffic_restores_curve_uses_server_midnight_and_bounds_retries(self):
        self.run_node(r"""
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];
let now=1000,clicked=0,failed=false;
const state={appActive:true,trafficOpen:true,trafficCurve:"n1"};
const els={},$=id=>els[id]??={setAttribute(){},classList:{add(){},remove(){}},
  querySelectorAll(){return [{dataset:{curve:"n1"},click(){clicked++}}]}};
const data={day_key:"d1",generated_at:1000,next_day_start_ts:1002,summary:{},nodes:[],peaks:{}};
const ctx=vm.createContext({$,state,location:{hash:"#traffic"},t:String.raw,Date:{now:()=>now},
  abortGetsByTag(){},fmtBytes:String,trafficTime:()=>"",api:async()=>{if(failed)throw Error("offline");return data}});
vm.runInContext("let trafficVersion=0,trafficDay='';"+src.match(/^  async function openTraffic\([\s\S]*?^  }$/m)[0],ctx);
(async()=>{
  await ctx.openTraffic(true);assert.equal(clicked,1);assert.equal(state.trafficDue,3000);
  now=3000;data.day_key="d2";data.next_day_start_ts=1000+23*3600;
  await ctx.openTraffic(true);assert.equal(clicked,2);assert.match($("traffic-date").textContent,/d2/);
  assert.equal(state.trafficDue,now+23*3600000);
  failed=true;
  for(const expected of [now+30000,now+30000,Infinity]){
    await ctx.openTraffic(true);assert.equal(state.trafficDue,expected);
  }
  failed=false;await ctx.openTraffic(true);assert.equal(state.trafficFailures,0);assert.equal(clicked,3);
})().catch(e=>{console.error(e);process.exitCode=1});
""")

    def test_recovery_single_flight_wake_and_filter_preservation(self):
        self.run_node(r"""
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const src=fs.readFileSync(process.argv[1],"utf8").split("<script>")[1].split("</script>")[0];
const state={appActive:true,sessionVersion:2,isGuest:false,lastTick:Date.now()-50000};
const el={value:"R1",set innerHTML(_){this.value=""},appendChild(){}};
let checks=0,wakes=[];
const ctx=vm.createContext({state,t:String.raw,document:{hidden:false,createElement:()=>({})},$:()=>el,
  syncVisibility:e=>wakes.push(e.type),api:async url=>{
    if(url==="/api/auth/me"){checks++;return {guest:false}}
    return {rules:[{rule_id:"R1",name:"fixture"}]};
  }});
for(const name of ["recoverDashboard","wakeOnInteraction","loadRules"]){
  vm.runInContext(src.match(new RegExp("^  (?:async )?function "+name+"\\([\\s\\S]*?^  }$","m"))[0],ctx);
}
(async()=>{
  ctx.wakeOnInteraction();assert.deepEqual(wakes,["focus"]);
  await Promise.all([ctx.recoverDashboard(),ctx.recoverDashboard()]);
  assert.equal(checks,1);assert.deepEqual(wakes,["focus","online"]);assert.equal(el.disabled,false);
  await ctx.loadRules();assert.equal(el.value,"R1");
})().catch(e=>{console.error(e);process.exitCode=1});
""")

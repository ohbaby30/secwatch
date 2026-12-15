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
const ctx = vm.createContext({state, document:{hidden:false}, $:()=>({}), Date:{now:()=>now},
  setTimeout:timer, setInterval:(fn,d)=>timer(fn,d,true), clearTimeout:id=>timers.delete(id),
  clearInterval:id=>timers.delete(id), beepAlert:()=>alerts++, updateFeed:(k,v)=>{if(v==="stale") stale.push(k)},
  api:async k=>{requests.push([k,now]);return {}},
  EventSource:class {addEventListener(k,fn){handlers[k]=fn;}}});
for(const name of ["queueFeed","cancelRefreshes","stopPolling","scheduleRefresh","syncVisibility",
                   "connectSSE","createRefresher","refreshAll"]) {
  vm.runInContext(js.match(new RegExp("^  (?:async )?function "+name+"\\([\\s\\S]*?^  }$","m"))[0],ctx);
}
for (const name of ["summary","events"]) {
  ctx[name==="events"?"loadEvents":"loadSummary"]=ctx.createRefresher(()=>name,()=>{},undefined,name);
}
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
  emit("event_update");ctx.stopPolling();assert.equal(timers.size,0);
})().catch(e=>{console.error(e);process.exitCode=1});
"""
        result = subprocess.run(["node", "-e", script, str(page)], text=True,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

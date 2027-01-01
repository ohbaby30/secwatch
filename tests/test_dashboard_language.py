"""Offline regression tests for the bilingual dashboard."""
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess
import unittest


PAGE = Path(__file__).resolve().parents[1] / "secwatch-hub/hub/static/index.html"
MARKUP, SCRIPT = PAGE.read_text(encoding="utf-8").split("<script>")
SCRIPT = SCRIPT.split("</script>")[0]
CATALOG_RE = re.compile(r"  const english = (\{.*?\n  \});", re.S)
CATALOG = CATALOG_RE.search(SCRIPT)
HAN = re.compile(r"[\u3400-\u9fff]")
FIELD = re.compile(r"\{\w+\}")


class Labels(HTMLParser):
    def __init__(self):
        super().__init__()
        self.keys = set()

    def handle_data(self, data):
        if HAN.search(data):
            self.keys.add(data.strip())

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if value and HAN.search(value):
                if name not in ("title", "alt", "aria-label", "placeholder"):
                    raise AssertionError((name, value))
                self.keys.add(value)


def source_keys(markup, script):
    labels = Labels()
    labels.feed(markup.replace('lang="zh-CN">中文</button>', 'lang="zh-CN"></button>', 1))
    code = CATALOG_RE.sub("", script)
    # City aliases serve the Chinese view only. Provider names are translated.
    geo = re.search(r"  const _cnGeoCities = .*?  function fmtGeo", code, re.S)
    labels.keys.update(re.findall(r'"([\u3400-\u9fff]+)"', geo[0].partition("const _cnIsps")[2]))
    code = code[:geo.start()] + re.sub(r'"[\u3400-\u9fff]+"', '""', geo[0]) + code[geo.end():]

    # Reduce innermost tags first so that an unregistered literal in an
    # interpolation, or anywhere in an untagged template, remains visible.
    tag = re.compile(r"\bt`((?:[^`$]|\$\{[^`{}]*\})*)`")

    def collect(match):
        indices = iter(range(100))

        def field(expr):
            if HAN.search(expr[0]):
                raise AssertionError(expr[0])
            return "{" + str(next(indices)) + "}"

        key = re.sub(r"\$\{[^{}]*\}", field, match[1]).replace(r"\n", "\n")
        labels.keys.add(key)
        return "translated"

    while tag.search(code):
        code = tag.sub(collect, code)
    for line in code.splitlines():
        if HAN.search(line):
            raise AssertionError("Untranslated source: " + line.strip())
    return labels.keys


class DashboardLanguageTests(unittest.TestCase):
    def test_catalog_matches_sources_and_parameters(self):
        pairs = json.loads(CATALOG[1], object_pairs_hook=list)
        translations = dict(pairs)
        self.assertEqual(len(pairs), len(translations))
        self.assertEqual(set(translations), source_keys(MARKUP, SCRIPT))
        for key, value in pairs:
            variants = value if isinstance(value, list) else [value]
            if isinstance(value, list):
                self.assertEqual(len(value), 2)
                self.assertIn("{0}", key)
            for text in variants:
                self.assertTrue(text.strip(), key)
                self.assertNotRegex(text, HAN)
                self.assertNotRegex(text, r'[<>"]')
                self.assertEqual(sorted(FIELD.findall(key)), sorted(FIELD.findall(text)), key)

    def test_new_literals_cannot_bypass_registration(self):
        for snippet in ('alert("新提示")', '`<b>新提示 ${count}</b>`',
                        't`时间 ${ok ? "新提示" : ""}`'):
            with self.assertRaises(AssertionError):
                source_keys(MARKUP, SCRIPT + snippet)
        for snippet in ('t`新提示 ${count}`', 't`新提示`'):
            self.assertNotEqual(set(json.loads(CATALOG[1])), source_keys(MARKUP, SCRIPT + snippet))
        self.assertIn("新提示", source_keys(MARKUP + '<input placeholder="新提示">', SCRIPT))

    def test_statuses_are_not_translated_text_comparisons(self):
        self.assertNotRegex(SCRIPT, r'(?:[!=]==?|\.endsWith\()\s*(?:t\s*)?["`][^"`\n]*[\u3400-\u9fff]')
        self.assertNotRegex(SCRIPT, r'severityLabel\([^)]*\)\.split|textContent(?:\.trim\(\))?\s*===')
        self.assertIn('ev.status_code === "auto_archived"', SCRIPT)
        self.assertIn('g.enabled && !expired', SCRIPT)
        self.assertIn('data-viewed=', SCRIPT)
        self.assertIn('if (diagBox.loading)', SCRIPT)

    @unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
    def test_dashboard_sessions_and_rendering(self):
        result = subprocess.run(["node", "-e", BROWSER, str(PAGE)], text=True,
                                capture_output=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)


BROWSER = r"""
const assert = require("node:assert/strict"), vm = require("node:vm");
const source = require("node:fs").readFileSync(process.argv[1],"utf8")
  .split("<script>")[1].split("</script>")[0];
const tick = () => new Promise(setImmediate);
function storage() {
  const map = new Map();
  return {getItem:k=>map.get(k),setItem:(k,v)=>map.set(k,v),removeItem:k=>map.delete(k)};
}
async function boot(initial, me, local, sessionStorage = storage(), summaryLang = me.lang) {
  const elements = new Map(), requests = [], timers = [], alerts = [], questions = [];
  function element(id) {
    if (elements.has(id)) return elements.get(id);
    const classes = new Set(id === "boot-screen" ? [] : ["hidden"]), handlers = {};
    const el = {
      id, value:"", textContent:"", innerHTML:"", options:[], dataset:{}, handlers,
      classList:{add:k=>classes.add(k),remove:k=>classes.delete(k),contains:k=>classes.has(k),
                 toggle:(k,on)=>on?classes.add(k):classes.delete(k)},
      setAttribute(k,v){this[k]=v}, removeAttribute(k){delete this[k]},
      addEventListener(k,f){handlers[k]=f}, querySelectorAll(){return []},
      querySelector(){return element(id+"-child")}, parentElement:{replaceChildren(){},removeAttribute(){},setAttribute(){}}, reset(){}, appendChild(){},
      getAttribute(k){return this[k]??null},
    };
    elements.set(id,el);
    return el;
  }
  const staticText = {data:" 登录账号 ", parentElement:{closest:()=>null}};
  const attr = element("test-input");
  attr.placeholder="当前密码";
  let first = true;
  const document = {
    documentElement:element("root"),body:{hidden:true},hidden:false,
    getElementById:element, createElement:element,addEventListener(){},
    querySelectorAll:s=>s.startsWith("[aria-label]")?[attr]:[],
    createTreeWalker:()=>({nextNode:()=>first?(first=false,staticText):null})
  };
  document.documentElement.lang = initial;
  const localStorage = storage();
  localStorage.setItem("secwatch_guest_lang",local);
  const location = {hash:"",reloads:0,reload(){this.reloads++},replace(url){this.url=url}};
  const reply = {lang:summaryLang,generated_at:Date.now()/1000,nodes:[],trend_24h:[],
    top_ips:[],active_service_visitors:[],kpi:{online_nodes:0,total_nodes:0,offline_nodes:0,
    open_high_alerts:0,attacks_24h:0,unique_attack_ips_24h:0}};
  const responses = {"/api/auth/me":me,"/api/dashboard/summary":reply,"/api/events":{total:0,events:[]}};
  class Stream extends EventTarget { constructor(url){super();this.url=url} close(){} }
  class Notification { static permission="granted"; constructor(title, options){alerts.push([title,options])} }
  const ctx = vm.createContext({document,location,localStorage,sessionStorage,
    window:{addEventListener(){},Notification,confirm:q=>{questions.push(q);return false}},Notification,NodeFilter:{SHOW_TEXT:4},URLSearchParams,
    EventSource:Stream,EventTarget,MessageEvent,AbortController,FormData,
    setInterval(){return 1},clearInterval(){},setTimeout(f,ms){timers.push({f,ms});return timers.length},
    clearTimeout(i){if(timers[i-1]) timers[i-1].cancelled=true},
    async fetch(url,init) {
      requests.push([url,init]);
      const data=responses[url.split("?")[0]]||{};
      return {status:data.error?403:200,ok:!data.error,json:async()=>data};
    }});
  vm.runInContext(source.replace("  // Init", "  globalThis.ui = {state,changeLanguage,renderSummary,fmtGeo,renderEventsTable,openDrawer,t,focusRow,loadGuests,renderNodesManage};\n  // Init"),ctx);
  assert.equal(document.body.hidden,true);
  await tick();
  assert.equal(document.body.hidden,false);
  assert.ok(ctx.ui.state.appActive);
  assert.equal(ctx.ui.state.feeds.summary,"ok");
  assert.equal(ctx.ui.state.feeds.events,"ok");
  return {...ctx.ui,document,questions,requests,reply,responses,localStorage,location,staticText,attr,element,timers,alerts};
}
(async()=>{
  const zh=await boot("zh-CN",{lang:"zh"},"en");
  assert.equal(zh.document.documentElement.lang,"zh-CN");
  assert.equal(zh.staticText.data," 登录账号 ");
  const controls=["rotate","toggle","del-node"].map(id=>zh.element(id));
  zh.element("nodes-manage-list").querySelectorAll = selector =>
    controls.filter(el=>selector==="[data-"+el.id+"]");
  const before=zh.requests.length;
  zh.renderNodesManage([{id:"n",name:"demo",enabled:true,status:"online"}]);
  for(const button of controls) {
    button["data-name"]="demo";
    button["data-en"]="0";
    await button.handlers.click();
    if (button.id==="toggle") {
      button["data-en"]="1";
      await button.handlers.click();
    }
  }
  assert.deepEqual(zh.questions,[
    "确认轮换节点「demo」的密钥？旧密钥将立即失效，需在目标服务器更新配置。",
    "确认禁用节点「demo」？","确认启用节点「demo」？","确认删除节点「demo」？删除后节点配置不可恢复。"
  ]);
  assert.equal(zh.requests.length,before);
  const admin=await boot("zh-CN",{lang:"en"},"zh");
  assert.equal(admin.document.documentElement.lang,"en");
  assert.equal(admin.staticText.data," Username ");
  assert.equal(admin.attr.placeholder,"Current password");
  assert.equal(admin.element("language-help").textContent.includes("notification"),true);
  assert.equal(admin.t("共 {0} 条",[1]),"1 event");
  assert.equal(admin.t("共 {0} 条",[0]),"0 events");
  assert.equal(admin.t("已为 {0} ({1}) 加白 {2}",["$&{1}","R","ip"]),
               "Added ip to the allowlist for $&{1} (R).");
  assert.equal(admin.fmtGeo({is_private:true}),"Private network");
  assert.match(admin.fmtGeo({country_code:"CN",city:"Shanghai",asn:"17621"}),/^China · Shanghai · China Unicom/);
  assert.equal(admin.fmtGeo({country_code:"US"}),"United States");
  assert.equal(admin.fmtGeo({country_name:"China",city:"Beijing"}),"China · Beijing");
  const ev={id:3,rule_id:"SSH-102",node_name:"<img>",severity:"critical",status:"resolved",
    status_code:"auto_archived",status_badge:"Custom",display_title:"<script-x>",raw:{text:"证据"},
    geo:{city:"<svg>",country_code:"CN"},ts:100};
  admin.renderEventsTable([ev]);
  const table=admin.element("events-tbody").innerHTML;
  assert.match(table,/st-auto/);
  assert.doesNotMatch(table,/<img>|<svg>|<script-x>|[\u3400-\u9fff]/);
  assert.match(admin.focusRow(ev),/Critical · Custom/);
  admin.responses["/api/events/3"]={event:ev};
  await admin.openDrawer(3);
  const raw=JSON.parse(admin.element("d-raw").textContent);
  assert.equal(raw["Latest evidence"].text,"证据");
  admin.responses["/api/guests"]={now:100,accounts:[{id:1,username:"example",enabled:true,expires_at:100},
    {id:2,username:"other",enabled:true,expires_at:101}],audit:[]};
  await admin.loadGuests();
  assert.match(admin.element("guest-list").innerHTML,/st-ignored">Expired[\s\S]*st-resolved">Active/);
  admin.state.notifyPerm=true;
  admin.state.sse.dispatchEvent(new MessageEvent("event",{data:JSON.stringify(
    {status:"open",notify:true,severity:"critical",title:"Successful SSH login",summary:"Review logins."})}));
  assert.match(admin.alerts[0][0],/Successful SSH login/);
  assert.equal(admin.alerts[0][1].lang,"en");
  admin.responses["/api/settings/language"]={error:"Denied"};
  await admin.changeLanguage("zh");
  assert.equal(admin.location.reloads,0);
  assert.equal(admin.document.documentElement.lang,"en");
  assert.match(admin.element("toast").textContent,/Unable to change/);
  const [url,init]=admin.requests.at(-1);
  assert.equal(url,"/api/settings/language");
  assert.equal(init.method,"POST");
  assert.equal(init.headers["X-SecWatch-CSRF"],"1");
  assert.deepEqual(JSON.parse(init.body),{lang:"zh"});
  assert.ok(admin.requests.every(([,req])=>!req.headers["X-SecWatch-Lang"]));
  admin.responses[url]={ok:true,lang:"zh"};
  await admin.changeLanguage("zh");
  assert.equal(admin.location.reloads,1);

  const storageTab=storage();
  const tab=await boot("en",{lang:"en"},"zh",storageTab);
  const modal=tab.element("modal-backdrop");
  modal.classList.remove("hidden");
  tab.element("wl-note").value="unsaved";
  tab.reply.lang="zh";
  tab.state.sse.dispatchEvent(new MessageEvent("node_update",{data:'{"language":true}'}));
  const refresh=tab.timers.find(v=>!v.cancelled&&v.ms<=3000);
  assert.ok(refresh);
  refresh.f();
  await tick();
  assert.equal(tab.requests.filter(([u])=>u.includes("summary")).length,2);
  assert.equal(tab.location.reloads,0);
  assert.equal(tab.element("wl-note").value,"unsaved");
  tab.element("btn-close-modal").handlers.click();
  assert.equal(tab.location.reloads,1);
  tab.renderSummary(tab.reply);
  assert.equal(tab.location.reloads,1);

  const stale=await boot("en",{lang:"en"},"zh",storageTab,"zh");
  assert.equal(stale.location.reloads,0);
  const guest=await boot("zh-CN",{lang:"zh",guest:true,now:1,expires_at:3601,session_end:3001},"en");
  assert.equal(guest.document.documentElement.lang,"en");
  assert.equal(guest.requests[0][0],"/api/auth/me");
  assert.equal(guest.requests[0][1].headers["X-SecWatch-Lang"],undefined);
  assert.equal(guest.state.sse.url,"/api/stream?compact=1");
  assert.equal(guest.location.reloads,0);
  await guest.changeLanguage("zh");
  assert.equal(guest.localStorage.getItem("secwatch_guest_lang"),"zh");
  assert.equal(guest.location.reloads,1);
  await guest.element("btn-logout").handlers.click();
  assert.equal(guest.document.documentElement.lang,"zh-CN");
  assert.equal(guest.staticText.data," 登录账号 ");
  assert.equal(guest.attr.placeholder,"当前密码");
  assert.ok(guest.requests.every(([url])=>url!=="/api/settings/language"));
  assert.ok(guest.requests.slice(1).every(([,req])=>req.headers["X-SecWatch-Lang"]==="en"));
})().catch(e=>{console.error(e);process.exitCode=1});
"""

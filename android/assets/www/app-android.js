"use strict";
const $ = id => document.getElementById(id);
const DEMO_HASH = [
  "WPA*01*0b429a849c5ad5c68a8a9f32481eeaa2*001318aabbcc*3825d3a5f624*546573744e6574***02",
  "WPA*02*9f2e0bec2574204f5a28395ee870904e*001318aabbcc*3825d3a5f624*546573744e6574*a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf*0203007502010a00100000000000000007505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001630140100000fac040100000fac040100000fac020000*00"
].join("\n");
const DEMO_BRUTE_HASH = "WPA*01*78bca0b9ecf96d83ec77273645020abb*001318aabbcc*3825d3a5f624*546573744e6574***02"; // password 00001234
const DEMO_WORDS = ["password","letmein","dragon","hunter","sunshine","qwerty","admin1234","CorrectHorseBatteryStaple","welcome1","iloveyou"];
const DEFAULT_RULES = ["identity","lower","capitalize","append123","append_digits","append_bang","append2026"];

let state = {
  hashFileB64: null, hashFileName: "", wordlistB64: null, wordlistName: "",
  hashNative: false, wordlistNative: false, targetIndex: null,
  demoWords: false, inspected: null, jobId: null, pollTimer: null, mode: "wordlist",
  resumeOffset: null,
};

function esc(s){return String(s ?? "").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function fmtInt(n){return Number(n||0).toLocaleString();}
function fmtDur(s){ if(s==null||!isFinite(s)) return "—"; s=Math.round(s); const Y=31557600; if(s>=Y){const y=s/Y; return (y>=10?Math.round(y):y.toFixed(1))+" years";} if(s>=86400) return Math.round(s/86400)+" days"; if(s>=3600) return Math.round(s/3600)+"h"; const m=Math.floor(s/60); if(m>=1) return m+"m "+(s%60)+"s"; return s+"s"; }
function readB64(file){return new Promise((res,rej)=>{const r=new FileReader();r.onload=()=>res(String(r.result).split(",")[1]);r.onerror=rej;r.readAsDataURL(file);});}
function fmtSize(n){ return n>=1048576 ? (n/1048576).toFixed(2)+" MiB" : (n/1024).toFixed(1)+" KiB"; }
// Android APK: pick files natively (bytes stay in Java - no giant base64
// strings through the WebView, and the system picker isn't MIME-filtered).
const androidNativePick = typeof AndroidBridge!=="undefined" && !!AndroidBridge && typeof AndroidBridge.pickFile==="function";
function chooseHashFile(){ if(androidNativePick){ try{ AndroidBridge.pickFile("hash"); return; }catch(e){} } $("hashFile").click(); }
function chooseWordlistFile(){ if(androidNativePick){ try{ AndroidBridge.pickFile("wordlist"); return; }catch(e){} } $("wordlistFile").click(); }
window.onNativeFilePicked=function(kind){
  let meta=null;
  try{ meta=JSON.parse(AndroidBridge.getFileMeta(kind)); }catch(e){}
  if(!meta || meta.error){ showError(kind==="wordlist"?"crackError":"inspectError", (meta&&meta.error)||"could not read that file"); return; }
  if(kind==="wordlist"){
    state.wordlistNative=true; state.wordlistB64=null; state.wordlistName=meta.name; state.demoWords=false;
    $("wordlistName").textContent=`${meta.name} (${fmtSize(meta.size)})`;
  }else{
    state.hashNative=true; state.hashFileB64=null; state.hashFileName=meta.name; state.targetIndex=null;
    $("hashFileName").textContent=`${meta.name} (${fmtSize(meta.size)})`;
  }
};
// Android APK: the "server" is the native Java engine behind AndroidBridge.
function bridgeCall(raw){
  let d; try{ d=JSON.parse(raw); }catch(e){ throw new Error("native bridge error"); }
  if(d && d.error) throw new Error(d.error);
  return d;
}
async function postJSON(url,obj){
  let raw;
  if(url==="/api/inspect") raw=AndroidBridge.inspect(JSON.stringify(obj));
  else if(url==="/api/crack") raw=AndroidBridge.startCrack(JSON.stringify(obj));
  else if(url==="/api/benchmark") raw=AndroidBridge.benchmark();
  else if(url.startsWith("/api/jobs/") && url.endsWith("/stop")) raw=AndroidBridge.stopJob(url.split("/")[3]);
  else throw new Error("unsupported bridge call: "+url);
  return bridgeCall(raw);
}
function bridgeGetJob(id){ return bridgeCall(AndroidBridge.getJob(id)); }

function showError(el,msg){$(el).innerHTML = msg ? `<div class="err">${esc(msg)}</div>` : "";}

// ---- target input tabs / dropzone -----------------------------------------
function setTab(which){
  $("tabPaste").classList.toggle("active", which==="paste");
  $("tabFile").classList.toggle("active", which==="file");
  $("panePaste").classList.toggle("hidden", which!=="paste");
  $("paneFile").classList.toggle("hidden", which!=="file");
}
$("tabPaste").onclick=()=>setTab("paste");
$("tabFile").onclick=()=>setTab("file");
$("dropzone").onclick=()=>chooseHashFile();
["dragenter","dragover"].forEach(ev=>$("dropzone").addEventListener(ev,e=>{e.preventDefault();$("dropzone").classList.add("over");}));
["dragleave","drop"].forEach(ev=>$("dropzone").addEventListener(ev,e=>{e.preventDefault();$("dropzone").classList.remove("over");}));
$("dropzone").addEventListener("drop",e=>{const f=e.dataTransfer.files[0]; if(f) setHashFile(f);});
$("hashFile").addEventListener("change",e=>{if(e.target.files[0]) setHashFile(e.target.files[0]);});
async function setHashFile(f){ state.hashFileB64=await readB64(f); state.hashFileName=f.name; state.hashNative=false; state.targetIndex=null; $("hashFileName").textContent=`${f.name} (${(f.size/1024).toFixed(1)} KiB)`; }
$("hashText").addEventListener("input",()=>{ state.targetIndex=null; if(state.inspected) renderTargetChoice(); });

function hashPayload(){
  const ssid=$("ssidOverride").value.trim()||undefined;
  const raw_pmk=$("rawPmk").checked;
  if(!$("paneFile").classList.contains("hidden")){
    if(state.hashNative && androidNativePick)
      return {file_id:"hash", filename:state.hashFileName, ssid, raw_pmk};
    if(state.hashFileB64)
      return {file_b64:state.hashFileB64, filename:state.hashFileName, ssid, raw_pmk};
  }
  return {text:$("hashText").value, ssid, raw_pmk};
}

// ---- inspect ----------------------------------------------------------------
async function inspect(){
  showError("inspectError","");
  const d=await postJSON("/api/inspect",hashPayload());
  state.inspected=d; state.targetIndex=null;
  $("inspectSummary").textContent=`${d.count} target(s) found`;
  $("exportBtn").disabled=!d.count;
  $("startBtn").disabled=!d.targets.some(t=>t.essid||t.kind==="pmk"||t.raw_pmk);
  $("targets").innerHTML =
    (d.warnings||[]).map(w=>`<div class="small muted">⚠ ${esc(w)}</div>`).join("") +
    d.targets.map((t,i)=>`
      <div class="target" data-target-idx="${i}">
        <button type="button" class="chooseTarget small" data-idx="${i}">🎯 Crack only this one</button>
        <span class="kind ${esc(t.kind)}">${esc(t.kind.toUpperCase())}</span>
        <strong>${esc(t.essid||"(no ESSID — supply SSID above)")}</strong>
        <div class="mono muted">AP ${esc(t.mac_ap)} · STA ${esc(t.mac_sta)}</div>
        ${t.pmkid?`<div class="mono">PMKID ${esc(t.pmkid)}</div>`:""}
        ${t.mic?`<div class="mono">MIC ${esc(t.mic)}</div>`:""}
        <div class="small muted">source: ${esc(t.source)} · message-pair ${esc(t.message_pair)} · WPA${t.keyver===1?" (MD5 MIC)":" (SHA1 MIC)"}</div>
        ${(t.notes||[]).map(n=>`<div class="small" style="color:#f0c987">note: ${esc(n)}</div>`).join("")}
      </div>`).join("");
  document.querySelectorAll(".chooseTarget").forEach(b=>{ b.onclick=()=>{ state.targetIndex=parseInt(b.dataset.idx,10); renderTargetChoice(); }; });
  renderTargetChoice();
  return d;
}
function renderTargetChoice(){
  const box=$("targetChoice"); if(!box) return;
  const n=state.inspected ? state.inspected.targets.length : 0;
  if(!n){ box.classList.add("hidden"); box.innerHTML=""; return; }
  box.classList.remove("hidden");
  document.querySelectorAll("#targets .target").forEach((el,i)=>{
    el.style.outline = (state.targetIndex===i) ? "2px solid #e8a33d" : "";
    el.style.outlineOffset = "2px";
  });
  box.innerHTML = state.targetIndex==null
    ? `<span>🔎 ${n} handshake(s) detected. Cracking tries <strong>all</strong> of them (grouped by ESSID) — or tap <em>“Crack only this one”</em> on a card to target a single handshake.</span>`
    : `<span>🎯 Cracking <strong>only handshake #${state.targetIndex+1}</strong> of ${n}.</span> <button id="clearTargetChoice" type="button" class="small">Crack all instead</button>`;
  const clr=$("clearTargetChoice");
  if(clr) clr.onclick=()=>{ state.targetIndex=null; renderTargetChoice(); };
}
$("inspectBtn").onclick=()=>inspect().catch(e=>showError("inspectError",e.message));
$("exportBtn").onclick=()=>{
  if(!state.inspected) return;
  const lines=state.inspected.targets.map(t=>t.line22000).filter(Boolean);
  const blob=new Blob([lines.join("\n")+"\n"],{type:"text/plain"});
  const a=document.createElement("a"); a.href=URL.createObjectURL(blob); a.download="brutecracker.22000"; a.click();
  URL.revokeObjectURL(a.href);
};

// ---- rules ------------------------------------------------------------------
async function loadRules(){
  try{
    const h=bridgeCall(AndroidBridge.health());
    $("versionBadge").textContent=`v${h.version} · Android · offline · nothing leaves this device`;
    const box=$("rulesBox");
    box.innerHTML=h.rules.map(r=>`<label><input type="checkbox" value="${esc(r)}" ${DEFAULT_RULES.includes(r)?"checked":""}> ${esc(r)}</label>`).join("");
  }catch(e){ $("rulesBox").innerHTML='<span class="small muted">rules unavailable — is the server running?</span>'; }
}
function selectedRules(){return [...document.querySelectorAll("#rulesBox input:checked")].map(i=>i.value);}

// ---- wordlist / brute panes ---------------------------------------------------
$("modeWordlist").onclick=()=>setMode("wordlist");
$("modeBrute").onclick=()=>setMode("brute");
function setMode(m){
  state.mode=m;
  $("modeWordlist").classList.toggle("active",m==="wordlist");
  $("modeBrute").classList.toggle("active",m==="brute");
  $("wordlistPane").classList.toggle("hidden",m!=="wordlist");
  $("brutePane").classList.toggle("hidden",m!=="brute");
}
$("wordlistFile").addEventListener("change",async e=>{
  const f=e.target.files[0]; if(!f) return;
  state.wordlistB64=await readB64(f); state.wordlistName=f.name; state.demoWords=false; state.wordlistNative=false;
  $("wordlistName").textContent=`${f.name} (${(f.size/1024).toFixed(1)} KiB)`;
});
if(androidNativePick){
  const wf=$("wordlistFile"), btn=$("pickWordlistBtn");
  if(wf) wf.style.display="none";
  if(btn){ btn.classList.remove("hidden"); btn.onclick=()=>chooseWordlistFile(); }
}
const CHARSET_SIZES={digits:10,lower:26,upper:26,lower_digits:36,alpha:52,alnum:62,printable:94};
function updateBruteEstimate(){
  const n=CHARSET_SIZES[$("charset").value]||0;
  const mn=Math.max(8,parseInt($("minLen").value||"8",10)||8);
  const mx=Math.max(mn,Math.min(63,parseInt($("maxLen").value||"8",10)||8));
  let total=0n; for(let len=mn;len<=mx;len++){ let pow=1n; for(let i=0;i<len;i++) pow*=BigInt(n); total+=pow; }
  const start=Math.max(0,parseInt($("bruteStart").value||"0",10)||0);
  const lim=Math.max(0,parseInt($("bruteLimit").value||"0",10)||0);
  const remaining = BigInt(start)<total ? total-BigInt(start) : 0n;
  const runTotal = lim>0 ? (remaining<BigInt(lim)?remaining:BigInt(lim)) : remaining;
  const tRun=Number(runTotal)/500, tFullFast=Number(total)/5000;
  const el=$("bruteEstimate");
  el.innerHTML=`Full space: ${total.toLocaleString()} candidates (length ${mn}-${mx}).<br>`+
    (runTotal===0n ? `<b>Nothing left at offset ${start.toLocaleString()}.</b>`
      : `This run tries candidate #${(start+1).toLocaleString()} onwards — ${runTotal.toLocaleString()} candidates`+
        (lim>0?` (chunk limit ${lim.toLocaleString()})`:"")+
        `, ~${fmtDur(tRun)} at 500/s.`)+
    (tFullFast>86400 && runTotal>0n ? `<br>The full space would take ~${fmtDur(tFullFast)} even at 5,000/s — chunk it, use Wordlist + rules, or export 22000 to hashcat/GPU.`
                                   : `<br>Enumeration starts at the first charset character, so only passwords early in that order are reachable.`);
  el.classList.toggle("bad", Number(runTotal)/5000>86400);
}
$("charset").addEventListener("change",updateBruteEstimate);
$("minLen").addEventListener("input",updateBruteEstimate);
$("maxLen").addEventListener("input",updateBruteEstimate);
$("bruteStart").addEventListener("input",updateBruteEstimate);
$("bruteLimit").addEventListener("input",updateBruteEstimate);
document.querySelectorAll(".chunk-preset").forEach(btn=>{
  btn.onclick=()=>{ $("bruteStart").value="0"; $("bruteLimit").value=btn.dataset.limit; updateBruteEstimate(); };
});
$("resumeBtn").onclick=()=>{
  if(state.resumeOffset==null) return;
  setMode("brute");
  $("bruteStart").value=state.resumeOffset;
  updateBruteEstimate();
  startCrack();
};

// ---- cracking -----------------------------------------------------------------
$("startBtn").onclick=startCrack;
$("stopBtn").onclick=async()=>{ if(state.jobId) await postJSON(`/api/jobs/${state.jobId}/stop`,{}).catch(()=>{}); };
async function startCrack(){
  showError("crackError","");
  try{
    if(!state.inspected) await inspect();
    const payload={hash:hashPayload(), mode:state.mode};
    if(state.targetIndex!=null) payload.target_index=state.targetIndex;
    if(state.mode==="wordlist"){
      payload.rules=selectedRules();
      if(!payload.rules.length) throw new Error("pick at least one mutation rule (identity = plain wordlist)");
      if(state.demoWords) payload.words=DEMO_WORDS;
      else if(state.wordlistNative && androidNativePick) payload.wordlist_file_id="wordlist";
      else if(state.wordlistB64) payload.wordlist_b64=state.wordlistB64;
      else throw new Error("choose a wordlist file first (or click “Load demo”)");
    }else{
      if($("rawPmk").checked) throw new Error("Brute force can't generate raw PMKs (22001 needs a file of 64-hex PMKs) — uncheck the raw-PMK box and use Wordlist mode.");
      const mn=parseInt($("minLen").value,10), mx=parseInt($("maxLen").value,10);
      if(!Number.isInteger(mn)||!Number.isInteger(mx)||mn<8||mx>63||mx<mn)
        throw new Error("WPA passphrases are 8-63 chars: set min length >= 8 and max length between min and 63. Shorter candidates are never tested.");
      const st=parseInt($("bruteStart").value,10), lm=parseInt($("bruteLimit").value,10);
      if(!Number.isInteger(st)||st<0||!Number.isInteger(lm)||lm<0)
        throw new Error("Chunk offset must be >= 0 and max-candidates-this-run >= 0 (0 = all remaining).");
      payload.charset=$("charset").value;
      payload.min_len=mn; payload.max_len=mx;
      payload.start=st; payload.limit=lm>0?lm:null;
    }
    const job=await postJSON("/api/crack",payload);
    state.jobId=job.id;
    $("startBtn").disabled=true; $("stopBtn").classList.remove("hidden");
    $("runPane").classList.remove("hidden"); $("foundBox").innerHTML="";
    $("resumeRow").classList.add("hidden"); state.resumeOffset=null;
    pollJob();
  }catch(e){ showError("crackError",e.message); }
}
function pollJob(){
  clearInterval(state.pollTimer);
  state.pollTimer=setInterval(async()=>{
    try{
      const j=bridgeGetJob(state.jobId);
      $("stTried").textContent=fmtInt(j.tried);
      $("stRate").textContent=`${fmtInt(j.rate)}/s`;
      $("stElapsed").textContent=fmtDur(j.elapsed);
      $("stEta").textContent=j.eta_seconds!=null?fmtDur(j.eta_seconds):"—";
      const cur=$("stCurrent"); if(cur) cur.textContent=`trying: ${j.current ?? "—"}  (candidate #${fmtInt(j.tried)})`;
      const bar=$("progressBar"); bar.firstElementChild.style.width=(j.progress??0)+"%";
      $("log").textContent=(j.log||[]).join("\n"); $("log").scrollTop=$("log").scrollHeight;
      const done=["found","exhausted","stopped","error"].includes(j.status);
      if(done){
        clearInterval(state.pollTimer);
        $("stopBtn").classList.add("hidden"); $("startBtn").disabled=false;
        bar.classList.toggle("done",j.status==="found");
        const canResume = j.status!=="found" && j.status!=="error" &&
          j.full_total!=null && j.next_offset!=null && j.next_offset<j.full_total;
        state.resumeOffset = canResume ? j.next_offset : null;
        $("resumeRow").classList.toggle("hidden",!canResume);
        if(canResume) $("resumeHint").textContent=`next chunk starts at offset ${fmtInt(j.next_offset)} of ${fmtInt(j.full_total)}`;
        if(j.status==="found"&&j.result&&j.result.password){
          $("foundBox").innerHTML=`<div class="found">🎉 Password found after ${fmtInt(j.tried)} candidates (${fmtDur(j.elapsed)})
            <div class="pw">${esc(j.result.password)}</div>
            <div class="small">ESSID ${esc(j.result.target?.essid||"")} · ${esc(j.result.target?.kind||"")} · AP ${esc(j.result.target?.mac_ap||"")}</div></div>`;
        }else if(j.status==="exhausted"){
          $("foundBox").innerHTML = canResume
            ? `<div class="err">Chunk complete — tried ${fmtInt(j.tried)} candidates (offsets ${fmtInt(j.start_offset)}–${fmtInt(j.next_offset-1)}), not found yet. “Run next chunk” continues from offset ${fmtInt(j.next_offset)}.</div>`
            : `<div class="err">Not found — exhausted ${fmtInt(j.tried)} candidates. Try a bigger wordlist or more rules.</div>`;
        }else if(j.status==="error"){
          $("foundBox").innerHTML=`<div class="err">Error: ${esc(j.error||"unknown")}</div>`;
        }else{
          $("foundBox").innerHTML=`<div class="muted small">Stopped after ${fmtInt(j.tried)} candidates.</div>`;
        }
      }
    }catch(e){ /* keep polling */ }
  },400);
}

// ---- benchmark + demo -----------------------------------------------------------
$("benchmarkBtn").onclick=async()=>{
  $("benchmarkBtn").disabled=true; $("benchmarkBtn").textContent="Benchmarking… (3s)";
  try{
    const b=await postJSON("/api/benchmark",{});
    $("runPane").classList.remove("hidden");
    $("foundBox").innerHTML=`<div class="ok-note">⚡ ${fmtInt(b.candidates_per_second)} candidates/sec on this CPU (${fmtInt(b.tried)} PBKDF2 runs in ${b.seconds}s). ${esc(b.note)}</div>`;
  }catch(e){ showError("crackError",e.message); }
  $("benchmarkBtn").disabled=false; $("benchmarkBtn").textContent="⚡ Benchmark CPU";
};
$("demoBtn").onclick=async()=>{
  setTab("paste"); $("hashText").value=DEMO_HASH; $("ssidOverride").value="";
  state.hashFileB64=null; state.hashNative=false; state.wordlistNative=false; state.targetIndex=null; state.demoWords=true; state.wordlistB64=null;
  $("wordlistName").textContent="built-in demo wordlist (hunter is in it — try the append123 rule)";
  document.querySelectorAll("#rulesBox input").forEach(i=>{ i.checked=["identity","append123"].includes(i.value); });
  try{ await inspect(); }catch(e){ showError("inspectError",e.message); }
};
$("demoBruteBtn").onclick=async()=>{
  setTab("paste"); $("hashText").value=DEMO_BRUTE_HASH; $("ssidOverride").value=""; $("rawPmk").checked=false;
  state.hashFileB64=null; state.hashNative=false; state.wordlistNative=false; state.targetIndex=null; state.demoWords=false; state.wordlistB64=null;
  setMode("brute"); $("charset").value="digits"; $("minLen").value="8"; $("maxLen").value="8"; $("bruteStart").value="0";
  updateBruteEstimate();
  try{ await inspect(); }catch(e){ showError("inspectError",e.message); }
};

loadRules(); updateBruteEstimate();

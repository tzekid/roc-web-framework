const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const {spawn} = require("node:child_process");
const {createInterface} = require("node:readline");
const {once} = require("node:events");
const {chromium, webkit} = require("playwright");

async function journey(engine, executablePath, base, label) {
  const browser = await engine.launch({executablePath, headless: true});
  try {
    const editor = await browser.newContext({javaScriptEnabled:false,httpCredentials:{username:"editor",password:"browser-fixture-editor"}});
    const reader = await browser.newContext({httpCredentials:{username:"reader",password:"browser-fixture-reader"},viewport:{width:390,height:844}});
    const form = await editor.newPage(), live = await reader.newPage();
    await Promise.all([form.goto(base),live.goto(base)]);
    await live.getByRole("heading",{name:"Requests"}).waitFor();
    assert.equal(await live.getByRole("button",{name:"Create request"}).count(),0);
    let extraReads=0;
    live.on("request",r=>{if(new URL(r.url()).pathname==="/")extraReads++;});
    const title = "Review "+label;
    const bytes=Buffer.from([0,47,255,1,16,128]);
    await form.getByLabel("Title").fill(title);
    await form.getByLabel("Attachment").setInputFiles({name:"notes.bin",mimeType:"application/octet-stream",buffer:bytes});
    await form.getByRole("button",{name:"Create request"}).click();
    await form.locator("#queue").getByText(title,{exact:true}).waitFor();
    await live.locator("#queue").getByText(title,{exact:true}).waitFor({timeout:10000});
    assert.equal(extraReads,0,"live fragment should arrive in the event stream");
    const target=await form.getByRole("listitem").filter({hasText:title}).getByRole("link").getAttribute("href");
    const allowed=await editor.request.get(base+target), denied=await reader.request.get(base+target);
    assert.deepEqual(await allowed.body(),bytes);assert.equal(denied.status(),403);
    await live.reload();
    await live.locator("#queue").getByText(title,{exact:true}).waitFor();
    console.log(label+": editor form, live reader, private download and reload passed.");
  } finally { await browser.close(); }
}

async function main(){
  const binary=path.resolve(process.argv[2]);
  const home=await fs.mkdtemp(path.join(os.tmpdir(),"roc-approvals-"));
  const secret=(role)=>"Basic "+Buffer.from(role+":browser-fixture-"+role).toString("base64");
  const child=spawn(binary,[],{env:{...process.env,ROC_WEB_PORT:"0",ROC_WEB_DB:path.join(home,"app.db"),APPROVALS_EDITOR_AUTH:secret("editor"),APPROVALS_READER_AUTH:secret("reader")},stdio:["ignore","pipe","inherit"]});
  const exit=once(child,"exit");
  const lines=createInterface({input:child.stdout});
  try{
    let base;
    for await(const line of lines) if(/^LISTEN \d+$/.test(line)){base="http://127.0.0.1:"+line.split(" ")[1];break;}
    assert.ok(base,"server stopped before listening");
    await journey(chromium,process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE,base,"Chromium");
    await journey(webkit,process.env.PLAYWRIGHT_WEBKIT_EXECUTABLE,base,"WebKit");
  }finally{
    lines.close();
    if(child.exitCode===null && child.signalCode===null)child.kill("SIGTERM");
    await exit;
    await fs.rm(home,{recursive:true,force:true});
  }
}
main().catch(e=>{console.error(e);process.exitCode=1;});

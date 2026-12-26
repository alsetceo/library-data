const ORIGIN = "https://alsetceo.github.io";
const CALLBACK = "https://library-api.alsetceo.workers.dev/auth/callback";
const USER_ID = 343815330;
const REPO_ID = "1505293552";
const REPO = "alsetceo/library-data";
const LIBRARIES = { wishlist: { file: "wishlist.json" }, admin: { file: "admin.json" }, cats: { file: "cats.json" }, wardrobe: { file: "wardrobe.json" } };
const AUTH_PAGES = { app: "/my-life/", wishlist: "/my-life/wishlist/" };
const CATEGORIES = ["hair","skincare","body","dental","exercise","health","manicure","pedicure","tanning","makeup","lip","fragrance","clothing","shoes","accessories","jewelry","bags","essentials","catchall","discontinued"];
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const STATE_COOKIE = "__Host-library_state";
const SESSION_COOKIE = "__Host-library_session";

function b64(bytes) {
  return btoa(Array.from(bytes, b => String.fromCharCode(b)).join(""));
}
function unb64(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }
function b64url(bytes) { return b64(bytes).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,""); }
function fromUrl(s) { return unb64(s.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(s.length/4)*4,"=")); }
function random() { return b64url(crypto.getRandomValues(new Uint8Array(32))); }
function cookie(req,name) {
  for (const part of (req.headers.get("Cookie") || "").split(";")) {
    const [key,...value] = part.trim().split("=");
    if (key === name) return value.join("=");
  }
  return "";
}
function setCookie(name,value,age) {
  return name+"="+value+"; Path=/; Max-Age="+age+"; HttpOnly; Secure; SameSite=Lax";
}
async function key(env, purpose) {
  const material = await crypto.subtle.importKey("raw",encoder.encode(env.GITHUB_CLIENT_SECRET),"HKDF",false,["deriveKey"]);
  return crypto.subtle.deriveKey({name:"HKDF",hash:"SHA-256",salt:encoder.encode("alsetceo-library-api-v1"),info:encoder.encode(purpose)},material,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
async function seal(value,env,purpose) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({name:"AES-GCM",iv},await key(env,purpose),encoder.encode(JSON.stringify(value)));
  return b64url(iv)+"."+b64url(new Uint8Array(ciphertext));
}
async function unseal(value,env,purpose) {
  try {
    if (!value || value.length>8192) return null;
    const [iv,data,extra] = value.split(".");
    if (!iv || !data || extra || fromUrl(iv).length!==12) return null;
    const plain = await crypto.subtle.decrypt({name:"AES-GCM",iv:fromUrl(iv)},await key(env,purpose),fromUrl(data));
    const object=JSON.parse(decoder.decode(plain));
    return object.exp > Date.now() ? object : null;
  } catch { return null; }
}
function session(value) { return value && value.uid===USER_ID && typeof value.token==="string" ? value : null; }
function headers(req) {
  const h = new Headers({"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff","Vary":"Origin"});
  if (req.headers.get("Origin")===ORIGIN) h.set("Access-Control-Allow-Origin",ORIGIN);
  return h;
}
function json(req,body,status=200) {
  const h=headers(req);
  h.set("Content-Type","application/json; charset=utf-8");
  return new Response(JSON.stringify(body),{status,headers:h});
}
function redirect(req,url,cookies=[]) {
  const h=headers(req);
  h.set("Location",url);
  for(const c of cookies) h.append("Set-Cookie",c);
  return new Response(null,{status:302,headers:h});
}
function returnTo(req,library,envelope,cookies=[]) {
  return redirect(req,ORIGIN+AUTH_PAGES[library]+"#library_session="+encodeURIComponent(envelope),cookies);
}
async function github(path,token,options={}) {
  return fetch("https://api.github.com"+path,{
    ...options,
    headers:{"Accept":"application/vnd.github+json","Authorization":"Bearer "+token,"User-Agent":"alsetceo-library-api","X-GitHub-Api-Version":"2026-03-10","Cache-Control":"no-cache",...(options.headers||{})}
  });
}
async function login(req,url,env) {
  const library=url.searchParams.get("library")||"app";
  if (!Object.hasOwn(AUTH_PAGES,library)) return json(req,{error:"Unknown library"},400);
  const existing=cookie(req,SESSION_COOKIE);
  if (url.searchParams.get("fresh")!=="1" && session(await unseal(existing,env,"session"))) return returnTo(req,library,existing);
  const state=random(),verifier=random();
  const challenge=b64url(new Uint8Array(await crypto.subtle.digest("SHA-256",encoder.encode(verifier))));
  const stateValue=await seal({state,verifier,library,exp:Date.now()+600000},env,"oauth-state");
  const target=new URL("https://github.com/login/oauth/authorize");
  target.search=new URLSearchParams({client_id:env.GITHUB_CLIENT_ID,redirect_uri:CALLBACK,state,code_challenge:challenge,code_challenge_method:"S256",scope:"offline_access"});
  return redirect(req,target.href,[setCookie(STATE_COOKIE,stateValue,600)]);
}
async function callback(req,url,env) {
  const prior=await unseal(cookie(req,STATE_COOKIE),env,"oauth-state");
  if (!prior || !Object.hasOwn(AUTH_PAGES,prior.library) || !url.searchParams.get("code") || prior.state!==url.searchParams.get("state")) return json(req,{error:"Sign-in expired or invalid. Start again from your library."},400);
  const exchange=await fetch("https://github.com/login/oauth/access_token",{
    method:"POST",headers:{"Accept":"application/json","Content-Type":"application/x-www-form-urlencoded"},
    body:new URLSearchParams({client_id:env.GITHUB_CLIENT_ID,client_secret:env.GITHUB_CLIENT_SECRET,code:url.searchParams.get("code"),redirect_uri:CALLBACK,code_verifier:prior.verifier,repository_id:REPO_ID})
  });
  const result=await exchange.json();
  if (!exchange.ok || typeof result.access_token!=="string") return json(req,{error:"GitHub authorization failed."},401);
  const identity=await github("/user",result.access_token);
  if (!identity.ok || (await identity.json()).id!==USER_ID) return json(req,{error:"This account is not authorized."},403);
  const duration=Math.min(Number(result.expires_in)||28800,28800)-60;
  const envelope=await seal({uid:USER_ID,token:result.access_token,exp:Date.now()+duration*1000},env,"session");
  return returnTo(req,prior.library,envelope,[setCookie(STATE_COOKIE,"",0),setCookie(SESSION_COOKIE,envelope,duration)]);
}
function validWishlist(data) {
  if (!data || typeof data!=="object" || Array.isArray(data) || Object.keys(data).length!==1 || !data.items || Object.keys(data.items).length!==CATEGORIES.length) return false;
  const seen=new Set();
  for (const category of CATEGORIES) {
    if (!Array.isArray(data.items[category])) return false;
    for (const item of data.items[category]) {
      if (!item || ![3,4].includes(Object.keys(item).length) || Object.keys(item).some(k=>!["id","name","status","note"].includes(k)) || (Object.hasOwn(item,"note") && (typeof item.note!=="string" || item.note.length>1000)) || typeof item.id!=="string" || !item.id || item.id.length>100 || seen.has(item.id) || typeof item.name!=="string" || !item.name.trim() || item.name.length>200) return false;
      if (category==="discontinued" ? item.status!==null : !["priority","purchased","stocked"].includes(item.status) && !(category==="catchall"&&item.status===null)) return false;
      seen.add(item.id);
    }
  }
  return true;
}
function validAdmin(data) {
  if (!data || typeof data!=="object" || Array.isArray(data) || Object.keys(data).length!==1 || !data.items || typeof data.items!=="object" || Array.isArray(data.items) || Object.keys(data.items).length!==3) return false;
  const fields={monthly:["id","name","charge","amount"],yearly:["id","name","expiry","charge","amount"],recurring:["id","name","frequency","charge","amount","autoship"]};
  const seen=new Set();
  for (const [category,keys] of Object.entries(fields)) {
    if (!Array.isArray(data.items[category])) return false;
    for (const item of data.items[category]) {
      if (!item || typeof item!=="object" || Array.isArray(item) || Object.keys(item).length!==keys.length || !keys.every(k=>Object.hasOwn(item,k)) || typeof item.id!=="string" || !item.id || item.id.length>100 || seen.has(item.id) || typeof item.name!=="string" || !item.name.trim() || item.name.length>200) return false;
      if (item.amount!==null && (!Number.isFinite(item.amount) || item.amount<0 || item.amount>100000000 || Math.abs(item.amount*100-Math.round(item.amount*100))>0.00001)) return false;
      for (const key of keys.filter(k=>["expiry","charge","frequency"].includes(k))) if (typeof item[key]!=="string" || item[key].length>100) return false;
      if (category==="recurring" && typeof item.autoship!=="boolean") return false;
      seen.add(item.id);
    }
  }
  return true;
}
function validCats(data) {
  if (!data || typeof data!=="object" || Array.isArray(data) || Object.keys(data).length!==1 || !data.items || typeof data.items!=="object" || Array.isArray(data.items) || Object.keys(data.items).length!==8) return false;
  for (const name of ["blue","henry","harley","lila","max","rocky","maverick","ellie"]) {
    const item=data.items[name];
    if (!item || typeof item!=="object" || Array.isArray(item) || Object.keys(item).length!==3 || ![true,false,null,"monitor"].includes(item.dentalNeeded) || ![true,false,null].includes(item.appointmentScheduled) || typeof item.notes!=="string" || item.notes.length>4000) return false;
  }
  return true;
}
function validWardrobe(data) {
  const groups = data?.items;
  if (!data || Object.keys(data).length !== 1 || !groups || Object.keys(groups).length !== 3 || !["inventory","outfits","missing"].every(k => Array.isArray(groups[k]))) return false;
  const validText = (value, max, required = false) => typeof value === "string" && value.length <= max && (!required || value.trim().length > 0);
  const validImage = value => validText(value, 2048) && (!value || /^https:\/\/[^\s]+$/i.test(value));
  const seen = new Set();
  const validEntry = (item, keys) => item && typeof item === "object" && !Array.isArray(item) && Object.keys(item).length === keys.length && keys.every(k => Object.hasOwn(item,k)) && validText(item.id,100,true) && !seen.has(item.id) && validText(item.name,200,true);
  const categories = ["Tops","Bottoms","Dresses & jumpsuits","Outerwear","Shoes","Bags","Accessories","Loungewear & sleepwear","Activewear","Underwear"];
  for (const item of groups.inventory) {
    if (!validEntry(item,["id","name","category","color","image","note",...(Object.hasOwn(item||{},"backImage")?["backImage"]:[])]) || (Object.hasOwn(item||{},"backImage") && !validImage(item.backImage)) || !categories.includes(item.category) || !validText(item.color,100) || !validImage(item.image) || !validText(item.note,1000)) return false;
    seen.add(item.id);
  }
  const owned = new Set(seen);
  for (const outfit of groups.outfits) {
    if (!validEntry(outfit,["id","name","occasion","pieces","note"]) || !validText(outfit.occasion,100) || !validText(outfit.note,1000) || !Array.isArray(outfit.pieces) || !outfit.pieces.length || new Set(outfit.pieces).size !== outfit.pieces.length || !outfit.pieces.every(id => owned.has(id))) return false;
    seen.add(outfit.id);
  }
  for (const item of groups.missing) {
    if (!validEntry(item,["id","name","note"]) || !validText(item.note,1000)) return false;
    seen.add(item.id);
  }
  return true;
}
const VALIDATORS = { wishlist: validWishlist, admin: validAdmin, cats: validCats, wardrobe: validWardrobe };
async function sessionAPI(req,env) {
  if (req.headers.get("Origin")!==ORIGIN) return json(req,{error:"Origin not allowed"},403);
  if (req.method==="OPTIONS") {
    const h=headers(req);
    h.set("Access-Control-Allow-Methods","GET, OPTIONS");
    h.set("Access-Control-Allow-Headers","Authorization");
    return new Response(null,{status:204,headers:h});
  }
  if (req.method!=="GET") return json(req,{error:"Method not allowed"},405);
  const bearer=(req.headers.get("Authorization")||"").match(/^Bearer (.+)$/);
  const auth=session(await unseal(bearer?.[1],env,"session"));
  if (!auth) return json(req,{error:"Sign in again"},401);
  const identity=await github("/user",auth.token);
  if (identity.status===401) return json(req,{error:"Sign in again"},401);
  if (!identity.ok) return json(req,{error:"Unable to verify session"},502);
  if ((await identity.json()).id!==USER_ID) return json(req,{error:"Sign in again"},401);
  return json(req,{authenticated:true});
}
async function dataAPI(req,env,library) {
  if (req.headers.get("Origin")!==ORIGIN) return json(req,{error:"Origin not allowed"},403);
  if (req.method==="OPTIONS") {
    const h=headers(req);
    h.set("Access-Control-Allow-Methods","GET, PUT, OPTIONS");
    h.set("Access-Control-Allow-Headers","Authorization, Content-Type");
    return new Response(null,{status:204,headers:h});
  }
  if (!["GET","PUT"].includes(req.method)) return json(req,{error:"Method not allowed"},405);
  const bearer=(req.headers.get("Authorization")||"").match(/^Bearer (.+)$/);
  const auth=session(await unseal(bearer?.[1],env,"session"));
  if (!auth) return json(req,{error:"Sign in again"},401);
  const path="/repos/"+REPO+"/contents/"+LIBRARIES[library].file;
  if (req.method==="GET") {
    const result=await github(path+"?ref=main",auth.token);
    if (!result.ok) return json(req,{error:result.status===401?"Sign in again":"Could not load data"},result.status===401?401:502);
    const file=await result.json();
    const data=JSON.parse(decoder.decode(unb64(file.content.replace(/\s/g,""))));
    return json(req,{data,sha:file.sha});
  }
  if (!(req.headers.get("Content-Type")||"").startsWith("application/json")) return json(req,{error:"JSON required"},415);
  const input=await req.text();
  if (input.length>500000) return json(req,{error:"Data too large"},413);
  let body;
  try { body=JSON.parse(input); } catch { return json(req,{error:"Invalid JSON"},400); }
  if (!body || !/^[a-f0-9]{40}$/.test(body.sha||"") || !VALIDATORS[library](body.data)) return json(req,{error:"Invalid data"},400);
  const result=await github(path,auth.token,{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify({
    message:"Update "+library,content:b64(encoder.encode(JSON.stringify(body.data,null,2)+"\n")),sha:body.sha,branch:"main"
  })});
  if (result.status===409 || result.status===422) return json(req,{error:"The list changed elsewhere. Reload to avoid overwriting changes."},409);
  if (!result.ok) return json(req,{error:result.status===401?"Sign in again":"Could not save data"},result.status===401?401:502);
  const updated=await result.json();
  return json(req,{sha:updated.content.sha});
}
export default {
  async fetch(req,env) {
    try {
      const url=new URL(req.url);
      if (url.pathname==="/" && req.method==="GET") return json(req,{service:"library-api",status:"ok",schema:4});
      if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) return json(req,{error:"Authentication not configured"},503);
      if (url.pathname==="/auth/start" && req.method==="GET") return await login(req,url,env);
      if (url.pathname==="/auth/callback" && req.method==="GET") return await callback(req,url,env);
      if (url.pathname==="/auth/session") return await sessionAPI(req,env);
      const library=url.pathname.match(/^\/api\/([a-z-]+)$/)?.[1];
      if (library && Object.hasOwn(LIBRARIES,library)) return await dataAPI(req,env,library);
      return json(req,{error:"Not found"},404);
    } catch { return json(req,{error:"Unexpected server error"},500); }
  }
};

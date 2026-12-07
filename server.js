import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import { timingSafeEqual, randomUUID } from "node:crypto";
import { askEngine } from "./providers.js";

const app = express();
const PORT = Number(process.env.PORT || 3000);
app.disable("x-powered-by");
app.use(helmet());
app.use(cors({origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(",").map(s=>s.trim()) : true}));
app.use(express.json({limit:"1mb"}));

const usage = {total:0,success:0,failed:0,byEngine:{gemini:0,openrouter:0}};
const buckets = new Map();

function authorized(req) {
  const expected = process.env.GALAXY_API_KEY;
  const provided = req.get("x-api-key") || (req.get("authorization") || "").replace(/^Bearer\s+/i,"");
  if (!expected || !provided) return false;
  const a=Buffer.from(expected), b=Buffer.from(provided);
  return a.length===b.length && timingSafeEqual(a,b);
}
function auth(req,res,next) {
  if (!process.env.GALAXY_API_KEY) return res.status(503).json({error:"server_not_configured",message:"GALAXY_API_KEY is missing."});
  if (!authorized(req)) return res.status(401).json({error:"unauthorized",message:"Valid Galaxy API key required."});
  next();
}
function limit(req,res,next) {
  const key=req.get("x-api-key") || req.ip, now=Date.now();
  const windowMs=Number(process.env.RATE_LIMIT_WINDOW_MS || 60000), max=Number(process.env.RATE_LIMIT_MAX || 30);
  let b=buckets.get(key);
  if (!b || now-b.start>=windowMs) { b={start:now,count:0}; buckets.set(key,b); }
  if (b.count>=max) {
    const seconds=Math.max(1,Math.ceil((windowMs-(now-b.start))/1000));
    res.set("Retry-After",String(seconds));
    return res.status(429).json({error:"galaxy_rate_limit",message:"Galaxy AI request limit reached.",retryAfterSeconds:seconds});
  }
  b.count++; next();
}
function normalize(body) {
  if (Array.isArray(body.messages)) return body.messages
    .filter(m=>m && ["system","user","assistant"].includes(m.role))
    .map(m=>({role:m.role,content:String(m.content ?? "")}))
    .filter(m=>m.content.trim()).slice(-30);
  const history=Array.isArray(body.history)?body.history:[];
  const messages=history.filter(m=>m && ["system","user","assistant"].includes(m.role))
    .map(m=>({role:m.role,content:String(m.content ?? "")})).filter(m=>m.content.trim()).slice(-29);
  if (String(body.message ?? "").trim()) messages.push({role:"user",content:String(body.message).trim()});
  return messages;
}
const retryable=e => e.status===429 || e.status>=500 || !e.status;

app.get("/",(_req,res)=>res.json({service:"Galaxy AI API",version:"0.1.0",status:"running"}));
app.get("/health",(_req,res)=>res.json({service:"Galaxy AI API",version:"0.1.0",status:"ok"}));
app.get("/api/usage",auth,(_req,res)=>res.json({service:"Galaxy AI",...usage,note:"Counters are in-memory and reset on restart."}));

app.post("/api/chat",auth,limit,async(req,res)=>{
  const messages=normalize(req.body || {});
  if (!messages.length || !messages.some(m=>m.role==="user")) return res.status(400).json({error:"invalid_request",message:"Provide message or messages with a user message."});
  const selected=String(req.body?.provider || process.env.DEFAULT_PROVIDER || "gemini").toLowerCase();
  if (!["gemini","openrouter"].includes(selected)) return res.status(400).json({error:"invalid_provider"});
  usage.total++;
  const backup=selected==="gemini"?"openrouter":"gemini";
  try {
    let result, fallbackUsed=false;
    try { result=await askEngine(selected,messages); }
    catch(primary) {
      const backupKey=backup==="gemini"?process.env.GEMINI_API_KEY:process.env.OPENROUTER_API_KEY;
      if (!retryable(primary) || !backupKey || process.env.AUTO_FALLBACK==="false") throw primary;
      result=await askEngine(backup,messages); fallbackUsed=true;
    }
    usage.success++; usage.byEngine[result.engine]++;
    res.json({reply:result.reply,provider:"galaxy-ai",engine:result.engine,model:result.model,fallbackUsed,requestId:randomUUID()});
  } catch(e) {
    usage.failed++;
    if (e.retryAfter) res.set("Retry-After",String(e.retryAfter));
    const status=Number(e.status);
    res.status(status>=400&&status<=599?status:502).json({
      error:status===429?"provider_rate_limit":"provider_error",
      message:e.message || "Galaxy AI could not complete the request.",
      retryAfterSeconds:e.retryAfter ? Number(e.retryAfter) || undefined : undefined,
      requestId:randomUUID()
    });
  }
});

app.use((err,_req,res,_next)=>{
  if (err instanceof SyntaxError && "body" in err) return res.status(400).json({error:"invalid_json"});
  console.error("[Galaxy AI]",err);
  res.status(500).json({error:"internal_error",message:"Unexpected server error."});
});
app.listen(PORT,()=>console.log(`Galaxy AI API 0.1.0 listening on ${PORT}`));

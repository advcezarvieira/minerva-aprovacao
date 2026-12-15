"use strict";
// No SDK/CDN, no storage, no analytics. All requests to one fixed project.
// Public legacy anon key, intentionally browser-visible; never substitute an admin key.
const PROJECT="https://zctcbbkodsrzecxkvpvd.supabase.co";
const el=id=>document.getElementById(id);
const key="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InpjdGNiYmtvZHNyemVjeGt2cHZkIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTcxOTUwNzEsImV4cCI6MjExMjc3MTA3MX0.BYrHzv2vMTNufrHGbJqteh-IJnI85tNS3w8AYDpDKhE";
let jwt="",factor="",selected=null,busy=false;
const msg=s=>{el("status").textContent=s;};
const clear=()=>{jwt="";factor="";selected=null;el("queue").replaceChildren();el("detail").textContent="";el("panel").hidden=true;el("decision").hidden=true;el("enroll").hidden=true;el("login").hidden=false;el("code").value="";el("initial-code").value="";el("password").value="";el("qr").removeAttribute("src");el("manual-secret").textContent="";el("mfa").hidden=true;el("binding-sql").textContent="";el("binding").hidden=true;};
const decode=t=>JSON.parse(atob(t.split(".")[1].replace(/-/g,"+").replace(/_/g,"/")));
function publicKey(k){try{const p=decode(k);return p.role==="anon"&&p.ref==="zctcbbkodsrzecxkvpvd";}catch{return false;}}
function session(t){if(typeof t!=="string"||t.length>8192)throw Error("Sessão inválida.");jwt=t;}
const safeErrors={unauthorized:"Sessão não autorizada. Entre novamente.",aal2_required:"Confirme o autenticador.",stale_version:"Versão mudou. Reabra o pedido.",not_pending:"Pedido não está mais pendente.",fresh_totp_required:"Código ou desafio não está fresco. Reabra o pedido.",wait_new_totp:"Aguarde 90 segundos entre decisões e use um novo código.",challenge_invalid:"Desafio inválido ou vencido. Reabra o pedido.",already_consumed:"Desafio já utilizado.",disabled:"Canal ainda não ativado pelo titular.",rate_limited:"Limite de tentativas atingido.",curation_stale:"O inventário mudou. Solicite nova proposta à Expert."};
async function call(path,method,data){
  const headers={apikey:key,"Content-Type":"application/json"};if(jwt)headers.Authorization="Bearer "+jwt;
  const r=await fetch(PROJECT+path,{method,headers,body:data===undefined?undefined:JSON.stringify(data),cache:"no-store",credentials:"omit",redirect:"error",referrerPolicy:"no-referrer",signal:AbortSignal.timeout(12000)});
  let x={};try{x=await r.json();}catch{}
  if(!r.ok||x.error)throw Error(safeErrors[x.error]||"Operação não confirmada. Não repita sem conferir o estado.");
  return x;
}
const auth=(p,m,d)=>call("/auth/v1"+p,m,d);
const api=(action,args={})=>call("/functions/v1/minerva-human","POST",{action,args});
const challenge=()=>auth("/factors/"+encodeURIComponent(factor)+"/challenge","POST",{});
async function verify(cid,code){
  if(!/^\d{6}$/.test(code))throw Error("Informe seis dígitos.");
  const v=await auth("/factors/"+encodeURIComponent(factor)+"/verify","POST",{challenge_id:cid,code});
  session(v.access_token);
}
function guard(fn){return async e=>{e?.preventDefault();if(busy)return;busy=true;for(const b of document.querySelectorAll("button"))b.disabled=true;
  try{await fn(e);}catch(ex){msg(ex instanceof Error?ex.message:"Operação não confirmada.");}finally{busy=false;for(const b of document.querySelectorAll("button"))b.disabled=false;}};}
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function bindingSQL(u,f){
  if(!UUID.test(u)||!UUID.test(f))throw Error("Identidade ou fator inválido.");
  return ["begin;","select pg_catalog.pg_advisory_xact_lock(44006,1);","update minerva_private.human_control",
    "set user_id='"+u+"'::uuid, factor_id='"+f+"'::uuid, enabled=true",
    "where singleton and not enabled","  and exists(select 1 from auth.mfa_factors",
    "    where id='"+f+"'::uuid and user_id='"+u+"'::uuid","      and factor_type='totp' and status='verified')",
    "returning enabled;","commit;"].join("\n");
}
el("copy-binding").addEventListener("click",guard(async()=>{
  const s=el("binding-sql").textContent;
  if(!s)throw Error("Confirme a sessão primeiro.");
  if(!navigator.clipboard?.writeText)throw Error("Copie manualmente o SQL exibido.");
  await navigator.clipboard.writeText(s);msg("SQL copiado. Execute apenas após autorização e gates de isolamento.");
}));

el("login").addEventListener("submit",guard(async()=>{
  if(!publicKey(key))throw Error("Chave pública do projeto indisponível.");
  const password=el("password").value;el("password").value="";
  const s=await auth("/token?grant_type=password","POST",{email:el("email").value.trim(),password});
  session(s.access_token);el("email").value="";
  const u=await auth("/user","GET");const factors=(u.factors||[]).filter(f=>f.factor_type==="totp"&&f.status==="verified");
  if(factors.length>1){clear();throw Error("Mais de um fator verificado. Titular deve selecionar um único fator em configuração controlada.");}
  el("login").hidden=true;el("mfa").hidden=false;
  if(factors.length===1){factor=factors[0].id;msg("Informe o código do Google Authenticator.");}
  else {el("enroll").hidden=false;msg("Primeiro acesso: cadastrar um fator TOTP.");}
}));
el("enroll-button").addEventListener("click",guard(async()=>{
  const f=await auth("/factors","POST",{factor_type:"totp",friendly_name:"MINERVA Titular",issuer:"MINERVA"});
  factor=f.id;const q=f.totp?.qr_code;
  if(typeof q==="string"&&q.startsWith("data:image/svg+xml"))el("qr").src=q;
  el("manual-secret").textContent=typeof f.totp?.secret==="string"?f.totp.secret:"";
  el("enroll-button").disabled=true;msg("Escaneie no autenticador e confirme com seis dígitos. Não fotografe nem compartilhe.");
}));
el("mfa").addEventListener("submit",guard(async()=>{
  if(!factor)throw Error("Cadastre o fator primeiro.");
  const code=el("initial-code").value;el("initial-code").value="";
  const c=await challenge();await verify(c.id,code);
  el("qr").removeAttribute("src");el("manual-secret").textContent="";el("enroll").hidden=true;
  el("mfa").hidden=true;el("panel").hidden=false;
  // First login may not yet have been pinned. Display only IDs, not secrets.
  const u=await auth("/user","GET");el("identity").textContent="Identidade: "+u.id+" | fator: "+factor;
  el("binding-sql").textContent=bindingSQL(u.id,factor);el("binding").hidden=false;
  msg("Sessão AAL2. Atualize a fila. No primeiro acesso, o titular deve vincular a identidade e o fator.");
}));
async function refresh(){
  selected=null;el("decision").hidden=true;el("detail").textContent="";
  const r=await api("list");if(r.factor_id!==factor)throw Error("Fator não corresponde ao titular cadastrado.");
  el("binding").hidden=true;el("binding-sql").textContent="";
  const q=el("queue");q.replaceChildren();
  for(const item of r.requests){const b=document.createElement("button");b.type="button";b.className="request";
    b.textContent=item.code+" · "+item.operation_type+" · versão "+item.expected_version;
    b.addEventListener("click",guard(async()=>{
      const v=await api("read",{request_id:item.id});selected=v;
      const isSeal=v.operation_type==="propose_blind_package";
      if(isSeal){
        const p=v.payload;const snap=p.snapshot;
        if(!snap||!Array.isArray(snap.documents)||!Array.isArray(p.primary_ids)||!Array.isArray(p.excluded_ids))throw Error("Pacote incompleto.");
        el("detail").textContent=JSON.stringify({pedido:v.request_id,caso:v.case_id,versao:v.expected_version,hash_do_pedido:v.request_sha256,
          modo:p.review_mode,motivo_direto:p.direct_reason??null,garantia:snap.assurance,epoca:snap.epoch,objetivo:p.objective,
          fatos_qualificados:p.qualified_facts,dados_processuais:p.procedural_data,hash_do_inventario:p.snapshot_sha256,
          fontes_primarias:snap.documents.filter(d=>p.primary_ids.includes(d.document_id)),
          fontes_excluidas:snap.documents.filter(d=>p.excluded_ids.includes(d.document_id)),
          contribuicoes_reservadas:snap.reserved_expert_ids,liberacao_anterior:snap.prior_release},null,2);
      }else el("detail").textContent=JSON.stringify(v,null,2);
      el("approve").textContent=isSeal?"Conferi e quero selar":"Aprovar";
      el("decision-note").textContent=isSeal?"Confira objetivo, fatos, inclusão e exclusão de cada fonte. Não sele se houver tese, direcionamento ou exposição prévia indevidamente omitida. O TOTP sela exatamente este pacote; não executa ato jurídico.":"A decisão registra autorização ou rejeição; não executa o pedido. Cada ação exige novo código.";
      el("decision").hidden=false;el("code").focus();msg(isSeal?"Confira integralmente a curadoria antes de selar.":"Leia o conteúdo antes de decidir. A decisão não executa a proposta.");
    }));q.append(b);}
  msg(r.requests.length?"Selecione um pedido.":"Nenhum pedido pendente nesta página (máximo 30).");
}
el("refresh").addEventListener("click",guard(refresh));
el("decision").addEventListener("submit",guard(async e=>{
  const choice=e.submitter?.value;
  if(!selected||!["approved","rejected"].includes(choice))throw Error("Selecione o pedido.");
  const code=el("code").value;el("code").value="";if(!/^\d{6}$/.test(code))throw Error("Informe seis dígitos.");
  const isSeal=selected.operation_type==="propose_blind_package";
  if(!confirm(isSeal&&choice==="approved"?"Confirma que conferiu integralmente as fontes, exclusões, fatos e ausência de tese? O código sela este pacote exato.":(choice==="approved"?"APROVAR":"REJEITAR")+" este pedido? Nenhum ato jurídico será executado."))return;
  const c=await challenge();
  const args={request_id:selected.request_id,challenge_id:c.id,expected_version:selected.expected_version,request_sha256:selected.request_sha256,choice};
  await api("bind",args);await verify(c.id,code);
  const receipt=await api("decide",args);
  selected=null;el("decision").hidden=true;el("detail").textContent=JSON.stringify(receipt,null,2);
  el("queue").replaceChildren();msg(receipt.sealed===true?"Pacote selado e autorização consumida. Nenhum ato jurídico executado.":"Decisão registrada. Nenhuma execução material. Atualize a fila.");
}));
el("logout").addEventListener("click",guard(async()=>{try{if(jwt)await auth("/logout?scope=local","POST",{});}finally{clear();msg("Sessão encerrada localmente.");}}));
window.addEventListener("pagehide",clear);

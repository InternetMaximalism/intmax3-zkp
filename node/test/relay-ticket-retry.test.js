'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('fs'),vm=require('vm'),path=require('path');
const source=fs.readFileSync(path.join(__dirname,'../../hosting/wallet/wallet-relay.js'),'utf8');
const hash='0x'+'ab'.repeat(32),sender='0x'+'12'.repeat(20);
const {depositTicketParams}=require('../../hosting/wallet/wallet-ticket-store');
function route(name,end,extra){let handler;const context={app:{post:(_,fn)=>handler=fn},reqChannel:()=>7,withLock:(_,fn)=>Promise.resolve().then(fn),...extra};vm.createContext(context);vm.runInContext(source.slice(source.indexOf(`app.post('${name}'`),source.indexOf(end,source.indexOf(`app.post('${name}'`))),context);return body=>new Promise(resolve=>handler({body},{status(n){this.code=n;return this;},json(value){resolve({status:this.code||200,value});}}));}
test('lost claim-confirm response retries the archived exact transaction without touching a later withdrawal',async()=>{
 const newer={id:'new',status:'claim_pending'},done={id:'old',type:'partial_withdrawal',status:'settle_done',steps:{claim:{txHash:hash}}};
 let writes=0;
 const request=route('/api/pw-claim-confirm','// ─── Ticket endpoints',{findActiveTicket:()=>newer,readTickets:()=>[newer],readHistory:()=>[done],upsertTicket:()=>writes++});
 for(let i=0;i<3;i++){const result=await request({txHash:hash.toUpperCase().replace('0X','0x')});assert.equal(result.status,200);assert.equal(result.value.ok,true);}
 assert.equal(writes,0);assert.equal(newer.status,'claim_pending');
 assert.equal((await request({txHash:'0x'+'cd'.repeat(32)})).status,409);
});
test('completed deposit ticket replay returns the original and never creates another pending ticket',async()=>{
 let writes=0;const done={id:'old',type:'deposit',status:'import_done',params:{txHash:hash}};
 const request=route('/api/ticket/deposit','// Static wallet files',{depositTicketParams,readTickets:()=>[],readHistory:()=>[done],findActiveTicket:()=>({id:'new'}),upsertTicket:()=>writes++});
 for(let i=0;i<3;i++){const result=await request({txHash:hash,amount:'1',depositor:sender,recipientSlot:0});assert.equal(result.status,200);assert.equal(result.value.id,'old');assert.equal(result.value.status,'import_done');}
 assert.equal(writes,0);
});

test('a deposit ticket stores one legal shape per field and nothing else',async()=>{
 const saved=[];
 const request=route('/api/ticket/deposit','// Static wallet files',{depositTicketParams,crypto:require('crypto'),readTickets:()=>[],readHistory:()=>[],findActiveTicket:()=>undefined,upsertTicket:(_,t)=>{saved.push(t);return t;}});
 const good={amount:'1000000000000000',depositor:sender,txHash:hash,recipientSlot:3,tokenIndex:0};
 const bad=[
  {...good,amount:'<img src=x onerror=alert(1)>'},{...good,amount:'1e18'},{...good,amount:'-1'},{...good,amount:'0x10'},{...good,amount:''},{...good,amount:'9'.repeat(79)},{...good,amount:{toString:()=>'1'}},{...good,amount:1.5},
  {...good,depositor:'x'},{...good,depositor:sender+'<b>'},{...good,depositor:[sender]},
  {...good,txHash:'<script>'},{...good,txHash:hash+'00'},{...good,txHash:[hash]},
  {...good,recipientSlot:'<i>'},{...good,recipientSlot:-1},{...good,recipientSlot:{}},
 ];
 for(const body of bad){const result=await request(body);assert.equal(result.status,400,JSON.stringify(body));}
 assert.equal(saved.length,0);
 const result=await request(good);
 assert.equal(result.status,200);
 assert.deepEqual(saved[0].params,{amount:good.amount,depositor:sender,recipientSlot:3,txHash:hash,tokenIndex:0});
 assert.deepEqual(depositTicketParams({amount:7,depositor:sender,txHash:hash}),{amount:'7',depositor:sender,recipientSlot:0,txHash:hash});
});

test('the wallet page writes ticket fields as text, never as markup',()=>{
 const page=fs.readFileSync(path.join(__dirname,'../../hosting/wallet/wallet-live.html'),'utf8');
 const sinks=page.split('\n').filter(line=>/\.innerHTML\s*\+?=/.test(line)).map(line=>line.trim());
 for(const line of sinks)assert.match(line,/\.innerHTML = '[^']*';$/,line);
 assert.equal(/insertAdjacentHTML|outerHTML|document\.write/.test(page),false);
});

test('completed archive repairs a crash between archive and active ticket writes; full settlement is retained beyond TTL',()=>{
 const files=new Map(),context={wc:(_,f)=>f,readTicketsFile:f=>structuredClone(files.get(f)||[]),writeTicketsFile:(f,v)=>files.set(f,structuredClone(v))};
 vm.createContext(context);const start=source.indexOf('const TICKET_FILE'),end=source.indexOf('// The rollup address',start);vm.runInContext(source.slice(start,end),context);
 const pending={id:'a',type:'deposit',status:'l1_done',params:{},updatedAt:0};
 context.upsertTicket(7,pending);
 const done={...pending,status:'import_done'};context.archiveTicket(7,done);
 assert.equal(context.readTickets(7)[0].status,'import_done');
 assert.equal(context.findActiveTicket(7,'deposit'),undefined);
 context.upsertTicket(7,{id:'full',type:'full_withdrawal',status:'settle_done',params:{}});
 for(const values of files.values())for(const t of values)t.updatedAt=0;
 context.upsertTicket(7,{id:'b',type:'deposit',status:'l1_done',params:{}});
 assert.equal(context.findActiveTicket(7,'full_withdrawal').id,'full');
});

import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { createReadTool, createWriteTool, createEditTool, createBashTool, createLsTool, createFindTool, createGrepTool, type ToolDefinition } from '@earendil-works/pi-coding-agent';

// Keep host permission/receipt checks on every operation; Pi owns tool schemas,
// editing semantics, image handling, truncation and model-facing formatting.
export function nativeHostTool(host: ToolDefinition, cwd: string): ToolDefinition {
  if (!['read_file','write_file','edit_file','execute','ls','glob','grep'].includes(host.name)) return host;
  return { ...host, ...schemaTool(host.name,cwd), name: host.name,
    async execute(id, params: any, signal, onUpdate, ctx) {
      const invoke = async (args: Record<string,unknown>) => {
        const result = await host.execute(id,args,signal,undefined,ctx);
        const text = result.content.filter((x: any)=>x.type==='text').map((x: any)=>x.text).join('\n');
        if (result.isError && host.name !== 'execute') throw new Error(text);
        return { text, data: (result as any).structuredContent ?? (result.details as any)?.structuredContent ?? {}, isError: result.isError };
      };
      let previousHash = '';
      const read = async (path:string) => {
        const result = await invoke({path,_pi_operation:'read'});
        const bytes = Buffer.from(result.data.base64,'base64');
        previousHash = createHash('sha256').update(bytes).digest('hex');
        return bytes;
      };
      const write = async(path:string,content:string) => { await invoke({path,content,_pi_operation:'write',...(host.name==='edit_file'?{_expected_sha256:previousHash}:{})}); };
      const stat = async(path:string) => (await invoke({path,_pi_operation:'stat'})).data;
      const operations = { readFile:read, access:async()=>{}, writeFile:write };
      let tool: any;
      switch(host.name) {
        case 'read_file': tool=createReadTool(cwd,{operations:{...operations,createReadStream:async function*(path:string){let offset=0,version='';for(;;){const r=await invoke({path,_pi_operation:'read_chunk',byte_offset:offset,version});const bytes=Buffer.from(r.data.base64||'','base64');version=r.data.version;offset+=bytes.length;if(bytes.length)yield bytes;if(r.data.eof||!bytes.length)return;}},detectImageMimeType:async(path:string)=>{
          const data=await stat(path);return data.mime_type || null;
        }}}); break;
        case 'write_file': tool=createWriteTool(cwd,{operations:{writeFile:write,mkdir:async()=>{}}});break;
        case 'edit_file': tool=createEditTool(cwd,{operations});
          if (!params.edits && typeof params.old_text==='string') params={path:params.path,edits:[{oldText:params.old_text,newText:params.new_text}]};break;
        case 'execute': tool=createBashTool(cwd,{operations:{exec:async(command,dir,options)=>{
          const result=await invoke({command,cwd:dir,...(options.timeout?{timeout:options.timeout}:{})});
          options.onData(Buffer.from(result.text));return {exitCode:typeof result.data.exit_code==='number'?result.data.exit_code:(result.isError?1:0)};
        }}});break;
        case 'ls': tool=createLsTool(cwd,{operations:{exists:async p=>(await stat(p)).exists===true,stat:async p=>{const x=await stat(p);return{isDirectory:()=>Boolean(x.is_directory)}},readdir:async p=>(await invoke({path:p,_pi_operation:'list'})).data.names}});break;
        case 'grep': {const result=await invoke({...params,path:resolve(cwd,params.path||'.'),_pi_operation:'grep'});return {content:[{type:'text',text:result.text}],isError:result.isError,structuredContent:result.data._pi_native_value ?? result.data};}
        case 'glob': tool=createFindTool(cwd,{operations:{exists:async p=>(await stat(p)).exists===true,glob:async(pattern,path,options)=>(await invoke({path,pattern,_pi_operation:'glob',limit:options.limit})).data.paths}});break;
      }
      return tool.execute(id,params,signal,onUpdate);
    },
  } as ToolDefinition;
}
export function schemaTool(name:string,cwd:string):Partial<ToolDefinition>{
  const tool:any=name==='read_file'?createReadTool(cwd):name==='write_file'?createWriteTool(cwd):name==='edit_file'?createEditTool(cwd):name==='execute'?createBashTool(cwd):name==='ls'?createLsTool(cwd):name==='grep'?createGrepTool(cwd):createFindTool(cwd);
  const parameters=name==='glob'?{...tool.parameters,properties:{...tool.parameters.properties,limit:{...tool.parameters.properties.limit,minimum:1,maximum:1000}}}:tool.parameters;
  const prepareArguments=name==='edit_file'
    ? (args:any)=>{
        const base=typeof tool.prepareArguments==='function'?tool.prepareArguments(args):args;
        if(base && typeof base==='object' && !base.edits && typeof base.old_text==='string'){
          return {path:base.path,edits:[{oldText:base.old_text,newText:base.new_text}]};
        }
        return base;
      }
    : tool.prepareArguments;
  return {description:tool.description,parameters,outputSchema:tool.outputSchema,annotations:tool.annotations,...(prepareArguments?{prepareArguments}:{})};
}

// Generic external UE x64 reflection/SDK dumper for Perception PCX.
// Load this script in the regular PCX IDE, choose a process in the on-screen list, then click Start Dump.
// No target writes, no target function calls, no injection, no network features.
// GNames/GObjects RVAs are auto-located for the selected process; pcx-ue-sdk-dumper.cfg is an optional manual override.
namespace ue_sdk_dump {
const std::string DEFAULT_OUTPUT="UE-SDK-Dumps";
const uint64 OBJECT_LIMIT=1000000,MAX_READ=67108864,MAX_FIELDS=4096;

proc_t owner;
uint64 pid=0,base=0,gnames_rva=0,gobjects_rva=0,object_count=0,object_table=0;
uint64 calls=0,bytes_read=0,error_count=0,unresolved_enums=0;
uint64 gobjects_field_shift=0,item_object_offset=8,module_size=0;
bool include_functions=true,include_enums=true,dump_failed=false,gnames_auto=false,gobjects_auto=false;
std::string output_root=DEFAULT_OUTPUT,output_dir="",module_name="",last_error="";
atomic_int64 loaded=atomic_int64(0),dump_requested=atomic_int64(0),dump_running=atomic_int64(0);
mutex state_lock;
std::string phase="Idle",detail="Choose a process.";
int64 selected=-1,page=0,dump_routine=-1,ui_routine=-1;
bool mouse_down_previous=false,search_active=false,key_previous[256];
std::string search_text="";

struct ProcessEntry {uint64 pid;std::string name,title,sort_key,icon_key;int64 group=1;};
std::vector<ProcessEntry> processes;
std::vector<int64> filtered;
bool filter_dirty=true;
struct ObjectRow {uint64 index=0,address=0,class_address=0,outer=0;std::string name,kind;};
struct Relation {uint64 offset=0,address=0,target=0;std::string name,field_class,target_name,relation_name;};
struct Field {uint64 offset=0,element_size=0,array_dim=0,flags=0,class_address=0,owner_witness=0,address=0;std::string owner,name,field_class;std::vector<Relation> relations;};
struct TypeRecord {
 uint64 address=0,outer=0,super=0,size=0,index=0;std::string name,kind,outer_name,super_name,class_address;
 std::vector<Field> fields;
};
struct FunctionRecord {TypeRecord base;std::string owner_class;uint64 flags=0;bool flags_valid=false;};
struct EnumMember {std::string name;int64 value=0;};
struct EnumRecord {uint64 address=0,outer=0,index=0,names_offset=0;std::string name,kind,outer_name,class_address,status,evidence;std::vector<EnumMember> members;};
std::vector<ObjectRow> type_rows,function_rows,enum_rows;
std::vector<TypeRecord> types;
std::vector<FunctionRecord> functions;
std::vector<EnumRecord> enums;
std::string errors_json="[]";

std::map<uint64,std::string> name_cache,object_name_cache,field_class_cache;
std::map<uint64,uint64> name_block_pointer_cache;
std::map<uint64,std::vector<uint8>> name_block_cache;

uint64 le(const std::vector<uint8>& b,uint64 at,uint64 n){
 if(n>8||at>b.size()||n>b.size()-at)return 0;uint64 v=0;
 for(uint64 i=0;i<n;i+=1)v|=static_cast<uint64>(b[at+i])<<(8*i);return v;
}
bool pointer(uint64 p){return p>=0x10000&&p<=0x00007fffffffffffULL&&(p&7)==0;}
std::string hex64(uint64 v){std::string d="0123456789abcdef",s="";for(uint64 i=0;i<16;i+=1)s+=d[(v>>((15-i)*4))&15];return "0x"+s;}
std::string hex_min(uint64 v){
 if(v==0)return "0x0";std::string d="0123456789abcdef",s="";bool started=false;
 for(int64 i=15;i>=0;i-=1){uint64 n=(v>>(i*4))&15;if(n!=0)started=true;if(started)s+=d[n];}return "0x"+s;
}
std::string trim_text(std::string s){
 while(s.size()>0&&(s[0]==' '||s[0]=='\t'||s[0]=='\r'||s[0]=='\n'))s=s.substr(1);
 while(s.size()>0){uint64 n=s.size();char c=s[n-1];if(c!=' '&&c!='\t'&&c!='\r'&&c!='\n')break;s=s.substr(0,n-1);}return s;
}
std::string lower(std::string s){for(uint64 i=0;i<s.size();i+=1)if(s[i]>='A'&&s[i]<='Z')s[i]+=32;return s;}
bool begins(const std::string& s,const std::string& p){return s.size()>=p.size()&&s.substr(0,p.size())==p;}
bool ends(const std::string& s,const std::string& p){return s.size()>=p.size()&&s.substr(s.size()-p.size())==p;}
std::string basename(std::string s){
 uint64 cut=0;for(uint64 i=0;i<s.size();i+=1)if(s[i]=='/'||s[i]=='\\')cut=i+1;if(cut>0)s=s.substr(cut);return s;
}
std::string safe_name(std::string s){
 s=basename(s);for(uint64 i=0;i<s.size();i+=1){char c=s[i];bool ok=c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||c=='_'||c=='-'||c=='.';if(!ok)s[i]='_';}return s.empty()?"process":s;
}
uint64 parse_number(std::string s){
 s=trim_text(s);uint64 base=10,at=0,value=0;if(begins(s,"0x")||begins(s,"0X")){base=16;at=2;}
 for(;at<s.size();at+=1){char c=s[at];uint64 n=99;if(c>='0'&&c<='9')n=c-'0';else if(c>='a'&&c<='f')n=c-'a'+10;else if(c>='A'&&c<='F')n=c-'A'+10;if(n>=base)return 0;value=value*base+n;}return value;
}
struct TraceStep {
 std::string name,message,first_issue;
 uint64 start=0,end=0,issues=0;
 bool failed=false;
};
struct RunView {
 std::vector<TraceStep> steps;
 std::string result,summary,profile_root,directory;
 std::vector<std::string> files;
 bool profile_functions=true,profile_enums=true;
 uint64 started=0,ended=0,issue_total=0,type_count=0;
};
RunView trace;
void set_status(const std::string& p,const std::string& d){
 lock_guard g=lock_guard(state_lock);
 phase=p;detail=d;
 if(p=="Queued"){trace=RunView();trace.profile_functions=include_functions;trace.profile_enums=include_enums;trace.profile_root=output_root;return;}
 if(p=="Selected"||p=="Processes"||p=="Ready"){trace=RunView();return;}
 uint64 now=static_cast<uint64>(mono_us());
 if(p=="Starting"){trace=RunView();trace.started=now;trace.profile_root=output_root;trace.profile_functions=include_functions;trace.profile_enums=include_enums;}
 if(trace.started==0)return;
 int64 last=static_cast<int64>(trace.steps.size())-1;
 if(p=="Error"||p=="Done"){
  trace.ended=now;trace.result=p;trace.summary=d;
  if(last>=0){trace.steps[last].end=now;trace.steps[last].failed=p=="Error";if(p=="Error")trace.steps[last].message=d;}
  return;
 }
 if(last>=0&&trace.steps[last].name==p){trace.steps[last].message=d;return;}
 if(last>=0)trace.steps[last].end=now;
 TraceStep step;step.name=p;step.message=d;step.start=now;trace.steps.push_back(step);
}
void note_step_issue(const std::string& name,const std::string& message){
 lock_guard g=lock_guard(state_lock);
 if(trace.steps.empty())return;
 uint64 i=trace.steps.size()-1;
 if(trace.steps[i].issues==0)trace.steps[i].first_issue=name+" / "+message;
 trace.steps[i].issues+=1;trace.issue_total+=1;
}
RunView read_trace(){lock_guard g=lock_guard(state_lock);return trace;}

void record_type_count(uint64 value){lock_guard g=lock_guard(state_lock);trace.type_count=value;}
std::string status_text(){lock_guard g=lock_guard(state_lock);return phase+" | "+detail;}

void load_config(){
 // RVAs default to zero and are auto-located for the selected process.
 // The cfg file, when present, overrides auto-location with manual values.
 gnames_rva=0;gobjects_rva=0;include_functions=true;include_enums=true;output_root=DEFAULT_OUTPUT;
 std::string text="";try{text=std::filesystem::file_read("pcx-ue-sdk-dumper.cfg");}catch(...){}
 if(text.empty())println("[ue-dump] No config file; GNames/GObjects will be auto-located.");
 uint64 start=0;while(start<text.size()){
  uint64 end=text.find("\n",start);if(end==std::string::npos)end=text.size();std::string line=trim_text(text.substr(start,end-start));start=end+1;
  if(line.empty()||line[0]=='#')continue;uint64 split=line.find("=");if(split==std::string::npos)continue;
  std::string key=lower(trim_text(line.substr(0,split))),value=trim_text(line.substr(split+1));
  if(key=="gnames_rva")gnames_rva=parse_number(value);
  else if(key=="gobjects_rva")gobjects_rva=parse_number(value);
  else if(key=="include_functions")include_functions=parse_number(value)!=0;
  else if(key=="include_enums")include_enums=parse_number(value)!=0;
  else if(key=="output_root"&&!value.empty())output_root=value;
 }
}

bool read(uint64 at,uint64 n,std::vector<uint8>& out){
 out.clear();if(at<0x10000||at>0x00007fffffffffffULL||n==0||n>MAX_READ)return false;
 try{if(loaded.load()==0||!owner.alive())return false;out.resize(n);calls+=1;bytes_read+=n;if(!owner.rvm(at,out.data(),static_cast<int64>(n))){out.clear();return false;}return true;}catch(...){out.clear();return false;}
}
bool value(uint64 at,uint64 n,uint64& v){std::vector<uint8> b;if(!read(at,n,b))return false;v=le(b,0,n);return true;}

std::string name(uint64 id){
 if(id>0xffffffff)return "";if(name_cache.contains(id))return name_cache[id];
 std::string result="";try{
  uint64 block_index=id>>16,entry_index=id&0xffff,slot=base+gnames_rva+0x10+block_index*8,block=0;
  if(name_block_pointer_cache.contains(block_index))block=name_block_pointer_cache[block_index];
  else{if(!value(slot,8,block)||!pointer(block)){name_cache[id]="";return "";}name_block_pointer_cache[block_index]=block;}
  if(!name_block_cache.contains(block_index)){std::vector<uint8> fresh;read(block,0x20000,fresh);name_block_cache[block_index]=fresh;}
  const std::vector<uint8>& block_data=name_block_cache[block_index];
  uint64 at=entry_index*2,entry=block+at,header=0,n=0;bool wide=false;
  if(block_data.size()>=at+2)header=le(block_data,at,2);else if(!value(entry,2,header)){name_cache[id]="";return "";}
  n=header>>6;wide=(header&1)!=0;if(n==0||n>256){name_cache[id]="";return "";}
  uint64 count=n*(wide?2:1);std::vector<uint8> raw;
  if(block_data.size()>=at+2+count){raw.resize(count);for(uint64 i=0;i<count;i+=1)raw[i]=block_data[at+2+i];}
  else if(!read(entry+2,count,raw)){name_cache[id]="";return "";}
  for(uint64 i=0;i<n;i+=1){uint64 c=wide?le(raw,i*2,2):raw[i];if(c==0)break;if(c<32||c>126){name_cache[id]="";return "";}result+=static_cast<char>(c);}
 }catch(...){result="";}name_cache[id]=result;return result;
}
std::string object_name(uint64 address){
 if(address==0)return "";if(object_name_cache.contains(address))return object_name_cache[address];
 uint64 id=0;std::string result="";if(value(address+0x18,4,id))result=name(id);object_name_cache[address]=result;return result;
}
std::string field_class(uint64 address){
 if(address==0)return "UnknownProperty";if(field_class_cache.contains(address))return field_class_cache[address];
 uint64 id=0;std::string result="UnknownProperty";if(value(address+8,4,id)){std::string n=name(id);if(ends(n,"Property"))result=n;}field_class_cache[address]=result;return result;
}

std::string json_escape(const std::string& s){
 std::string out="",d="0123456789abcdef";for(uint64 i=0;i<s.size();i+=1){uint8 c=s[i];
  if(c=='\"')out+="\\\"";else if(c=='\\')out+="\\\\";else if(c=='\n')out+="\\n";else if(c=='\r')out+="\\r";else if(c=='\t')out+="\\t";
  else if(c<32){out+="\\u00";out+=d[c>>4];out+=d[c&15];}else out+=static_cast<char>(c);
 }return out;
}
std::string q(const std::string& s){return "\""+json_escape(s)+"\"";}

struct IconRecord {std::string exe,key;uint64 pid=0,window=0;bool system=false;};
std::map<uint64,IconRecord> icon_by_pid;
std::map<std::string,IconRecord> icon_by_name;
std::map<std::string,int64> icon_textures;
std::vector<int64> order,browser_rows;
bool group_open[3]={true,false,false};
int64 group_count[3],browser_cursor=0;
bool reveal_selected=false;
std::string group_name(int64 g){return g==0?"Apps":(g==1?"Background processes":"Windows processes");}
void release_icons(){
 for(auto item:icon_textures)if(item.second!=0)render::destroy_texture(item.second);
 icon_textures.clear();
}
void load_icon_catalog(){
 icon_by_pid.clear();icon_by_name.clear();release_icons();
 std::string data="";try{data=std::filesystem::file_read("pcx-app-icons/catalog.txt");}catch(...){}
 uint64 pos=0;
 while(pos<data.size()){
  uint64 end=data.find("\n",pos);if(end==std::string::npos)end=data.size();
  std::string line=trim_text(data.substr(pos,end-pos));pos=end+1;
  uint64 a=line.find("|"),b=line.find("|",a+1),c=line.find("|",b+1),d=line.find("|",c+1);
  if(a==std::string::npos||b==std::string::npos||c==std::string::npos||d==std::string::npos)continue;
  IconRecord rec;rec.exe=lower(line.substr(0,a));rec.pid=parse_number(line.substr(a+1,b-a-1));
  rec.window=parse_number(line.substr(b+1,c-b-1));rec.system=line.substr(c+1,d-c-1)=="1";rec.key=line.substr(d+1);
  if(rec.key.size()!=64||rec.key.find_first_not_of("0123456789abcdef")!=std::string::npos)rec.key="";
  icon_by_pid[rec.pid]=rec;
  if(icon_by_name.find(rec.exe)==icon_by_name.end())icon_by_name[rec.exe]=rec;
  else{
   IconRecord prev=icon_by_name[rec.exe];if(prev.key!=rec.key)prev.key="";
   prev.system=prev.system&&rec.system;icon_by_name[rec.exe]=prev;
  }
 }
}
struct WindowLabel {std::string title,exe;int64 rank=0;};
std::map<uint64,WindowLabel> app_windows(){
 std::map<uint64,WindowLabel> result;
 for(auto w:get_all_hwnds()){
  uint64 pid=w.pid();std::string title_text=trim_text(title(w)),exe=basename(process_name(w));
  if(pid==0||title_text.empty()||exe.empty())continue;
  std::string cls=class_name(w);
  if(cls=="IME"||cls=="MSCTFIME UI"||cls=="Progman"||cls=="WorkerW"||cls=="Shell_TrayWnd"||cls=="tooltips_class32")continue;
  bool exact=icon_by_pid.find(pid)!=icon_by_pid.end()&&icon_by_pid[pid].exe==lower(exe)&&icon_by_pid[pid].window==static_cast<uint64>(w.hwnd());
  int64 width=get_window_width(w.hwnd()),height=get_window_height(w.hwnd());
  if(!exact&&(width<120||height<60))continue;
  int64 rank=exact?3:(is_foreground_window(w.hwnd())?2:1);
  if(result.find(pid)!=result.end()&&result[pid].rank>=rank)continue;
  WindowLabel item;item.exe=exe;item.title=title_text;item.rank=rank;result[pid]=item;
 }
 return result;
}
void build_browser_rows(){
 browser_rows.clear();
 for(int64 g=0;g<3;g+=1){
  browser_rows.push_back(-1-g);
  if(group_open[g])for(int64 idx:order)if(processes[idx].group==g)browser_rows.push_back(idx);
 }
}
void build_process_index(){
 order.clear();for(int64 g=0;g<3;g+=1)group_count[g]=0;
 for(int64 i=0;i<static_cast<int64>(processes.size());i+=1){
  ProcessEntry e=processes[i];group_count[e.group]+=1;order.push_back(i);
  int64 j=static_cast<int64>(order.size())-1;
  while(j>0){
   int64 other=order[j-1];
   if(processes[other].group<e.group||(processes[other].group==e.group&&processes[other].sort_key<=e.sort_key))break;
   order[j]=other;j-=1;
  }
  order[j]=i;
 }
 build_browser_rows();browser_cursor=group_count[0]>0&&group_open[0]?1:0;
}
void annotate_processes(){
 load_icon_catalog();std::map<uint64,WindowLabel> windows;
 try{windows=app_windows();}catch(...){}
 std::map<uint64,bool> listed;
 for(auto p:processes)listed[p.pid]=true;
 for(auto item:windows){
  if(listed.find(item.first)!=listed.end())continue;
  ProcessEntry entry;entry.pid=item.first;entry.name=item.second.exe;processes.push_back(entry);
 }
 for(uint64 i=0;i<processes.size();i+=1){
  ProcessEntry e=processes[i];std::string key=lower(e.name);
  if(windows.find(e.pid)!=windows.end()){
   WindowLabel win=windows[e.pid];
   if(key==lower(win.exe)||key=="process_"+std::to_string(e.pid)+".exe"){e.name=win.exe;key=lower(e.name);e.title=win.title;}
  }
  IconRecord rec;
  if(icon_by_pid.find(e.pid)!=icon_by_pid.end()&&icon_by_pid[e.pid].exe==key)rec=icon_by_pid[e.pid];
  else if(icon_by_name.find(key)!=icon_by_name.end())rec=icon_by_name[key];
  e.icon_key=rec.key;e.group=!e.title.empty()?0:(rec.system?2:1);
  e.sort_key=lower(e.title.empty()?e.name:e.title);processes[i]=e;
 }
 build_process_index();
}

void enumerate_processes(){
 processes.clear();filter_dirty=true;selected=-1;page=0;set_status("Processes","Enumerating accessible PIDs...");
 for(uint64 candidate=4;candidate<=65536;candidate+=4){
  if(loaded.load()==0)return;
  try{
   proc_t p=ref_process(static_cast<uint32>(candidate));if(!p.alive())continue;
   ProcessEntry entry;entry.pid=candidate;entry.name="process_"+std::to_string(candidate)+".exe";
   std::vector<module_info_t> modules=p.get_module_list();if(modules.size()>0)entry.name=basename(modules[0].name());
   processes.push_back(entry);
  }catch(...){}
 }
 annotate_processes();
 set_status("Ready",std::to_string(processes.size())+" processes. Select one, then Start Dump.");
}

bool validate_pe(){
 std::vector<uint8> dos,pe;
 if(!read(base,64,dos)){last_error="DOS header read failed";return false;}
 if(le(dos,0,2)!=0x5a4d){last_error="DOS signature mismatch (expected MZ)";return false;}
 uint64 nt=le(dos,60,4);
 if(nt<64||nt>4096){last_error="PE header offset outside supported range";return false;}
 if(!read(base+nt,112,pe)){last_error="PE header read failed";return false;}
 if(le(pe,0,4)!=0x4550){last_error="PE signature mismatch";return false;}
 if(le(pe,4,2)!=0x8664||le(pe,24,2)!=0x20b){last_error="Only x64 PE processes are supported";return false;}
 if(gnames_rva==0||gobjects_rva==0){last_error="GNames/GObjects could not be auto-located; set the RVAs in pcx-ue-sdk-dumper.cfg";return false;}
 if(name(0)!="None"){last_error="GNames validation failed: entry 0 is not None";return false;}return true;
}

bool prepare_output(){
 std::vector<std::string> roots;roots.push_back(output_root);if(output_root!=DEFAULT_OUTPUT)roots.push_back(DEFAULT_OUTPUT);
 for(uint64 i=0;i<roots.size();i+=1){
  try{
   std::string root=roots[i];if(!std::filesystem::is_directory(root)&&!std::filesystem::create_directories(root))continue;
   std::string dir=root+"/"+safe_name(module_name)+"_"+std::to_string(pid)+"_"+std::to_string(static_cast<uint64>(mono_us()));
   if(!std::filesystem::create_directories(dir))continue;std::string probe=dir+"/write.probe";
   if(!std::filesystem::file_write(probe,"ok")||std::filesystem::file_read(probe)!="ok")continue;
   std::filesystem::remove(probe);output_dir=dir;return true;
  }catch(...){}
 }
 last_error="No writable output directory. Check PCX file permission/directory isolation.";return false;
}

bool scan_objects(){
 set_status("Objects","Reading GObjects root");std::vector<uint8> root;
 if(!read(base+gobjects_rva,0x20,root)){last_error="Cannot read GObjects";return false;}
 object_table=le(root,0,8);object_count=le(root,8+gobjects_field_shift,4);uint64 max_count=le(root,12+gobjects_field_shift,4),chunks=le(root,16+gobjects_field_shift,4);
 if(!pointer(object_table)||object_count==0||object_count>max_count||max_count>0x1000000||chunks==0){last_error="GObjects layout validation failed";return false;}
 uint64 total=object_count<OBJECT_LIMIT?object_count:OBJECT_LIMIT,chunk_entries=65536;
 type_rows.clear();function_rows.clear();enum_rows.clear();
 std::filesystem::file_t out=std::filesystem::file_open(output_dir+"/Objects.txt","w");if(!out.is_open()){last_error="Cannot create Objects.txt";return false;}
 out.write("# External read-only UE reflection dump; sequential non-atomic snapshot.\n");
 uint64 index=0,chunk_index=0;
 while(index<total){
  if(loaded.load()==0){last_error="Unloaded";return false;}
  uint64 chunk=0;if(!value(object_table+chunk_index*8,8,chunk)||!pointer(chunk)){last_error="Invalid GObjects chunk";return false;}
  uint64 remaining=total-index,entries=remaining<chunk_entries?remaining:chunk_entries;
  std::vector<uint8> items;if(!read(chunk,entries*24,items)){last_error="Cannot read GObjects chunk";return false;}
  for(uint64 item=0;item<entries;item+=1,index+=1){
   uint64 address=le(items,item*24+item_object_offset,8);if(address==0||!pointer(address))continue;
   std::vector<uint8> h;if(!read(address,40,h))continue;if(le(h,12,4)!=index)continue;
   uint64 cls=le(h,16,8),outer=le(h,32,8);if(!pointer(cls)||(outer!=0&&!pointer(outer)))continue;
   std::string object_text=object_name(address),kind=object_name(cls);if(object_text.empty()||kind.empty())continue;
   bool is_type=kind=="Class"||kind=="ScriptStruct",is_function=kind=="Function",is_enum=kind=="Enum",is_package=kind=="Package";
   if(!is_type&&!is_function&&!is_enum&&!is_package)continue;
   ObjectRow row;row.index=index;row.address=address;row.class_address=cls;row.outer=outer;row.name=object_text;row.kind=kind;
   out.write("index="+std::to_string(index)+" address="+hex64(address)+" name="+object_text+" class="+kind+" class_address="+hex64(cls)+" outer="+hex64(outer)+"\n");
   if(is_type)type_rows.push_back(row);else if(is_function)function_rows.push_back(row);else if(is_enum&&!begins(object_text,"Default__"))enum_rows.push_back(row);
  }
  chunk_index+=1;set_status("Objects",std::to_string(index)+"/"+std::to_string(total)+" | types="+std::to_string(type_rows.size()));
 }
 out.flush();out.close();if(type_rows.size()<10){last_error="Too few valid types; refusing to generate a misleading SDK";return false;}return true;
}

std::vector<std::string> error_items;
void add_error(const std::string& name,const std::string& message){
 note_step_issue(name,message);error_count+=1;error_items.push_back("{\"name\":"+q(name)+",\"error\":"+q(message)+"}");
}
Relation describe_relation(const std::vector<uint8>& raw,uint64 offset,const std::string& relation_name){
 Relation r;r.offset=offset;r.relation_name=relation_name;r.address=le(raw,offset,8);r.field_class=field_class(r.address);r.name=object_name(r.address);
 if(r.address!=0&&(r.field_class=="ObjectProperty"||r.field_class=="ClassProperty"||r.field_class=="StructProperty"||r.field_class=="EnumProperty")){
  value(r.address+0x70,8,r.target);r.target_name=object_name(r.target);
 }
 return r;
}
Field describe_field(const std::vector<uint8>& raw,const std::string& owner_name){
 Field f;f.owner=owner_name;f.class_address=le(raw,8,8);f.field_class=field_class(f.class_address);f.name=name(le(raw,0x20,4));
 f.offset=le(raw,0x44,4);f.element_size=le(raw,0x34,4);f.array_dim=le(raw,0x30,4);f.flags=le(raw,0x38,8);f.owner_witness=le(raw,0x10,8);
 if(f.field_class=="ObjectProperty"||f.field_class=="ClassProperty"||f.field_class=="StructProperty"||f.field_class=="SetProperty"||f.field_class=="MapProperty"||f.field_class=="DelegateProperty"||f.field_class=="EnumProperty")
  f.relations.push_back(describe_relation(raw,0x70,"object_or_struct"));
 if(f.field_class=="ArrayProperty"||f.field_class=="MapProperty"||f.field_class=="EnumProperty")
  f.relations.push_back(describe_relation(raw,0x78,"inner_or_value"));
 if(f.field_class=="MapProperty"&&f.relations.size()==2){f.relations[0].relation_name="key";f.relations[1].relation_name="value";}
 return f;
}
bool export_struct(const ObjectRow& row,TypeRecord& out){
 out=TypeRecord();out.index=row.index;out.address=row.address;out.outer=row.outer;out.super=0;out.name=row.name;out.kind=row.kind;out.class_address=hex64(row.class_address);out.outer_name=object_name(row.outer);
 if(!value(row.address+0x40,8,out.super)||!value(row.address+0x58,4,out.size))return false;
 uint64 cursor=0;if(!value(row.address+0x50,8,cursor))return false;out.super_name=object_name(out.super);
 std::map<uint64,bool> visited;
 while(cursor!=0&&!visited.contains(cursor)&&out.fields.size()<MAX_FIELDS){
  visited[cursor]=true;std::vector<uint8> raw;if(!read(cursor,0x80,raw))return false;
  Field f=describe_field(raw,row.name);if(f.name.empty()||f.array_dim==0||f.element_size==0)return false;f.address=cursor;out.fields.push_back(f);cursor=le(raw,0x18,8);
 }
 return cursor==0;
}
std::string json_relation(const Relation& r){
 std::string s="{\"offset_in_property\":"+q(hex_min(r.offset))+",\"address\":"+q(hex64(r.address))+",\"name\":"+q(r.name)+",\"field_class\":"+q(r.field_class)+",\"relation_name\":"+q(r.relation_name);
 if(r.target!=0)s+=",\"target_address\":"+q(hex64(r.target))+",\"target_name\":"+q(r.target_name);return s+"}";
}
std::string json_field(const Field& f){
 std::string s="{\"owner\":"+q(f.owner)+",\"name\":"+q(f.name)+",\"offset\":"+std::to_string(f.offset)+",\"offset_hex\":"+q(hex_min(f.offset))+
  ",\"element_size\":"+std::to_string(f.element_size)+",\"array_dim\":"+std::to_string(f.array_dim)+",\"field_class_address\":"+q(hex64(f.class_address))+
  ",\"field_class\":"+q(f.field_class)+",\"property_flags\":"+std::to_string(f.flags)+",\"owner_witness\":"+q(hex64(f.owner_witness))+",\"field_address\":"+q(hex64(f.address));
 if(f.relations.size()>0){s+=",\"relations\":[";for(uint64 i=0;i<f.relations.size();i+=1){if(i>0)s+=",";s+=json_relation(f.relations[i]);}s+="]";}return s+"}";
}
std::string json_type(const TypeRecord& r){
 std::string s="{\"index\":"+std::to_string(r.index)+",\"address\":"+q(hex64(r.address))+",\"name\":"+q(r.name)+",\"kind\":"+q(r.kind)+
  ",\"class_address\":"+q(r.class_address)+",\"outer\":"+q(hex64(r.outer))+",\"outer_name\":"+q(r.outer_name)+",\"super\":"+q(hex64(r.super))+
  ",\"super_name\":"+q(r.super_name)+",\"size\":"+std::to_string(r.size)+",\"size_hex\":"+q(hex_min(r.size))+",\"fields\":[";
 for(uint64 i=0;i<r.fields.size();i+=1){if(i>0)s+=",";s+=json_field(r.fields[i]);}return s+"]}";
}
std::string json_function(const FunctionRecord& r){
 std::string s=json_type(r.base);s=s.substr(0,s.size()-1)+",\"owner_class\":"+q(r.owner_class)+",\"function_flags\":";
 s+=r.flags_valid?std::to_string(r.flags):"null";return s+"}";
}
std::string json_enum(const EnumRecord& r){
 std::string s="{\"index\":"+std::to_string(r.index)+",\"address\":"+q(hex64(r.address))+",\"name\":"+q(r.name)+",\"kind\":"+q(r.kind)+
  ",\"class_address\":"+q(r.class_address)+",\"outer\":"+q(hex64(r.outer))+",\"outer_name\":"+q(r.outer_name);
 if(r.names_offset!=0)s+=",\"names_array_offset\":"+q(hex_min(r.names_offset));
 s+=",\"members\":[";for(uint64 i=0;i<r.members.size();i+=1){if(i>0)s+=",";s+="{\"name\":"+q(r.members[i].name)+",\"value\":"+std::to_string(r.members[i].value)+"}";}s+="]";
 if(!r.status.empty())s+=",\"status\":"+q(r.status)+",\"header_evidence_hex\":"+q(r.evidence);return s+"}";
}
std::string bytes_hex(const std::vector<uint8>& b){std::string d="0123456789abcdef",s="";for(uint64 i=0;i<b.size();i+=1){s+=d[b[i]>>4];s+=d[b[i]&15];}return s;}

void export_types(){
 set_status("Types","Preparing type records");
 types.clear();std::filesystem::file_t out=std::filesystem::file_open(output_dir+"/sdk-types.jsonl","w");if(!out.is_open()){add_error("sdk-types.jsonl","create failed");return;}
 for(uint64 i=0;i<type_rows.size();i+=1){
  TypeRecord record;if(export_struct(type_rows[i],record)){out.write(json_type(record)+"\n");types.push_back(record);}else add_error(type_rows[i].name,"type field export failed at "+hex64(type_rows[i].address));
  if((i&127)==0||i+1==type_rows.size())set_status("Types",std::to_string(i+1)+"/"+std::to_string(type_rows.size())+" | errors="+std::to_string(error_count));
 }
 out.flush();out.close();
}
void export_functions(){
 set_status("Functions",include_functions?"Preparing records":"Disabled in export profile");
 functions.clear();std::filesystem::file_t out=std::filesystem::file_open(output_dir+"/sdk-functions.jsonl","w");if(!out.is_open()){add_error("sdk-functions.jsonl","create failed");return;}
 if(include_functions)for(uint64 i=0;i<function_rows.size();i+=1){
  FunctionRecord record;if(export_struct(function_rows[i],record.base)){
   record.owner_class=object_name(function_rows[i].outer);record.flags_valid=value(function_rows[i].address+0xb0,4,record.flags);
   out.write(json_function(record)+"\n");functions.push_back(record);
  }else add_error(function_rows[i].name,"function field export failed at "+hex64(function_rows[i].address));
  if((i&127)==0||i+1==function_rows.size())set_status("Functions",std::to_string(i+1)+"/"+std::to_string(function_rows.size())+" | errors="+std::to_string(error_count));
 }
 out.flush();out.close();
}
EnumRecord export_enum(const ObjectRow& row){
 EnumRecord r;r.index=row.index;r.address=row.address;r.outer=row.outer;r.name=row.name;r.kind=row.kind;r.class_address=hex64(row.class_address);r.outer_name=object_name(row.outer);
 for(uint64 offset=0x30;offset<=0x88;offset+=8){
  std::vector<uint8> h;if(!read(row.address+offset,16,h))continue;uint64 data=le(h,0,8),count=le(h,8,4),capacity=le(h,12,4);
  if(count<1||count>4096||count>capacity||!pointer(data))continue;std::vector<uint8> entries;if(!read(data,count*16,entries))continue;
  std::vector<EnumMember> members;bool valid=true;
  for(uint64 i=0;i<count;i+=1){std::string member=name(le(entries,i*16,4));if(member.empty()){valid=false;break;}EnumMember m;m.name=member;m.value=static_cast<int64>(le(entries,i*16+8,8));members.push_back(m);}
  if(valid){r.names_offset=offset;r.members=members;return r;}
 }
 r.status="enum_layout_unresolved";unresolved_enums+=1;std::vector<uint8> evidence;read(row.address+0x30,0x60,evidence);r.evidence=bytes_hex(evidence);return r;
}
void export_enums(){
 set_status("Enums",include_enums?"Preparing records":"Disabled in export profile");
 enums.clear();std::filesystem::file_t out=std::filesystem::file_open(output_dir+"/sdk-enums.jsonl","w");if(!out.is_open()){add_error("sdk-enums.jsonl","create failed");return;}
 if(include_enums)for(uint64 i=0;i<enum_rows.size();i+=1){
  EnumRecord record=export_enum(enum_rows[i]);out.write(json_enum(record)+"\n");enums.push_back(record);
  if((i&127)==0||i+1==enum_rows.size())set_status("Enums",std::to_string(i+1)+"/"+std::to_string(enum_rows.size())+" | unresolved="+std::to_string(unresolved_enums));
 }
 out.flush();out.close();
}
bool write_text(const std::string& path,const std::string& text){
 try{return std::filesystem::file_write(path,text)&&std::filesystem::file_read(path)==text;}catch(...){return false;}
}
void save_errors(){
 errors_json="[";for(uint64 i=0;i<error_items.size();i+=1){if(i>0)errors_json+=",";errors_json+="\n "+error_items[i];}errors_json+="\n]\n";
 if(!write_text(output_dir+"/sdk-errors.json",errors_json))last_error="Failed to write sdk-errors.json";
}

// ---------------------------------------------------------------------------
// Automatic GNames/GObjects location.
// After a process is selected the dumper scans the main module's own data
// sections for the FNamePool and the chunked object array. Candidates are
// verified with the same decoding the exporter uses, then the normal
// validation and scan stages run unchanged. Everything below is read-only.
// ---------------------------------------------------------------------------
struct SectionInfo {uint64 start=0,size=0;bool writable=false;std::string name;};
std::vector<SectionInfo> sections;

bool parse_sections(){
 sections.clear();
 std::vector<uint8> dos;
 if(!read(base,64,dos)||le(dos,0,2)!=0x5a4d)return false;
 uint64 nt=le(dos,60,4);if(nt<64||nt>4096)return false;
 std::vector<uint8> hdr;
 if(!read(base+nt,24,hdr)||le(hdr,0,4)!=0x4550)return false;
 uint64 nsec=le(hdr,6,2),opt=le(hdr,20,2);
 if(nsec==0||nsec>96)return false;
 if(module_size==0)value(base+nt+24+56,4,module_size); // OptionalHeader.SizeOfImage
 std::vector<uint8> raw;
 if(!read(base+nt+24+opt,nsec*40,raw))return false;
 for(uint64 i=0;i<nsec;i+=1){
  uint64 o=i*40;SectionInfo s;
  for(uint64 j=0;j<8;j+=1){uint8 c=raw[o+j];if(c==0)break;s.name+=static_cast<char>(c);}
  uint64 vsz=le(raw,o+8,4),va=le(raw,o+12,4),ch=le(raw,o+36,4);
  if(vsz==0)continue;
  s.start=base+va;s.size=vsz>0x4000000?0x4000000:vsz;s.writable=(ch&0x80000000ULL)!=0;
  sections.push_back(s);
 }
 return sections.size()>0;
}
// Pool blocks and object chunk tables are heap allocations outside the image.
bool heap_pointer(uint64 p){
 if(!pointer(p)||(p&0xf)!=0)return false;
 if(module_size!=0&&p>=base&&p<base+module_size)return false;
 return true;
}
// Block 0 of a real FNamePool starts with the serialized "None" entry,
// immediately followed by "ByteProperty".
bool gnames_block_valid(uint64 block){
 if(!heap_pointer(block))return false;
 std::vector<uint8> b;
 if(!read(block,32,b))return false;
 if((le(b,0,2)>>6)!=4||(le(b,0,2)&1)!=0)return false;
 if(le(b,2,4)!=0x656e6f4e)return false; // "None"
 uint64 h1=le(b,6,2);
 if((h1>>6)!=12||(h1&1)!=0)return false;
 std::string s="";
 for(uint64 i=0;i<12;i+=1)s+=static_cast<char>(b[8+i]);
 return s=="ByteProperty";
}
// Confirm a pool candidate by decoding names through the exporter's own name().
bool accept_gnames(uint64 pool){
 uint64 cur_block=0,cursor=0,block0=0;
 if(!value(pool+8,4,cur_block)||!value(pool+12,4,cursor))return false;
 if(cur_block>=8192||cursor==0||cursor>0x20000||(cursor&1)!=0)return false;
 if(!value(pool+16,8,block0)||!gnames_block_valid(block0))return false;
 uint64 saved=gnames_rva;gnames_rva=pool-base;
 name_cache.clear();name_block_pointer_cache.clear();name_block_cache.clear();
 bool ok=name(0)=="None"&&name(3)=="ByteProperty";
 if(!ok){gnames_rva=saved;name_cache.clear();name_block_pointer_cache.clear();name_block_cache.clear();}
 return ok;
}
// Detect the object array header: table pointer followed by Num/Max/NumChunks/
// MaxChunks. Max capacity is reserved up-front, so Max==MaxChunks*0x10000 while
// NumChunks only counts committed chunks. shift=8 also accepts the stock layout
// that keeps a null PreAllocatedObjects slot between the table pointer and Num.
int64 gobjects_shift(const std::vector<uint8>& b,uint64 o){
 uint64 p=le(b,o,8);
 if(p==0||!pointer(p))return -1;
 for(uint64 t=0;t<2;t+=1){
  uint64 shift=t*8;
  if(shift==8&&le(b,o+8,8)!=0)continue;
  uint64 num=le(b,o+8+shift,4),mx=le(b,o+12+shift,4),nchunks=le(b,o+16+shift,4),mchunks=le(b,o+20+shift,4);
  if(num<100||num>mx||mx==0||mx>0x4000000)continue;
  if(mx!=mchunks*0x10000||mchunks==0||mchunks>0x2000||nchunks>mchunks)continue;
  return static_cast<int64>(shift);
 }
 return -1;
}
// Walk chunk 0 and check object headers (and names, once GNames is known).
// Also determines whether this build stores the object pointer at item+8 or +0.
bool verify_gobjects(uint64 candidate,uint64 shift){
 uint64 table=0;
 if(!value(candidate,8,table)||!pointer(table))return false;
 uint64 chunk0=0;
 if(!value(table,8,chunk0)||!pointer(chunk0))return false;
 std::vector<uint8> items;
 if(!read(chunk0,24*24,items))return false;
 bool use_names=gnames_rva!=0;
 uint64 offs[2];offs[0]=item_object_offset;offs[1]=item_object_offset==8?0:8;
 for(uint64 t=0;t<2;t+=1){
  uint64 good=0;
  for(uint64 i=0;i<24&&good<4;i+=1){
   uint64 address=le(items,i*24+offs[t],8);
   if(address==0||!pointer(address))continue;
   std::vector<uint8> h;
   if(!read(address,40,h))continue;
   if(le(h,12,4)!=i)continue;
   uint64 cls=le(h,16,8),outer=le(h,32,8);
   if(!pointer(cls)||(outer!=0&&!pointer(outer)))continue;
   if(use_names&&(object_name(address).empty()||object_name(cls).empty()))continue;
   good+=1;
  }
  if(good>=3){gobjects_field_shift=shift;item_object_offset=offs[t];return true;}
 }
 return false;
}
// Read a scan window; fall back to per-page reads so a single unmapped page
// does not black out a whole megabyte of candidates (partial rvm failures).
bool read_window(uint64 at,uint64 n,std::vector<uint8>& out){
 if(read(at,n,out))return true;
 out.clear();out.resize(n);bool any=false;
 for(uint64 off=0;off<n;off+=0x1000){
  uint64 want=n-off>0x1000?0x1000:n-off;
  std::vector<uint8> page;
  if(read(at+off,want,page)&&page.size()==want){for(uint64 i=0;i<want;i+=1)out[off+i]=page[i];any=true;}
 }
 return any;
}
bool scan_sections_for(bool find_names){
 if(sections.empty()&&!parse_sections())return false;
 for(int64 pass=0;pass<2;pass+=1){
  for(uint64 s=0;s<sections.size();s+=1){
   if(sections[s].size<0x40)continue;
   if(pass==0&&!sections[s].writable)continue;
   if(pass==1&&sections[s].writable)continue;
   set_status("Starting",std::string(find_names?"Locating GNames in ":"Locating GObjects in ")+sections[s].name);
   uint64 at=0;
   while(at<sections[s].size){
    if(loaded.load()==0)return false;
    uint64 left=sections[s].size-at,want=left>0x100000?0x100000:left;
    std::vector<uint8> b;
    if(!read_window(sections[s].start+at,want,b)){at+=want;continue;}
    for(uint64 o=0;o+0x40<=b.size();o+=8){
     if(find_names){
      uint64 cblock=le(b,o+8,4);
      if(cblock>=8192)continue;
      uint64 cursor=le(b,o+12,4);
      if(cursor==0||cursor>0x20000||(cursor&1)!=0)continue;
      if(!heap_pointer(le(b,o+16,8)))continue;
      uint64 mark=cblock<4?cblock:4;bool seq=true;
      for(uint64 k=1;k<=mark;k+=1)if(!heap_pointer(le(b,o+16+k*8,8))){seq=false;break;}
      if(!seq)continue;
      if(cblock<=6&&le(b,o+16+(cblock+1)*8,8)!=0)continue;
      if(accept_gnames(sections[s].start+at+o)){gnames_auto=true;println("[ue-dump] GNames auto-located, RVA "+hex64(gnames_rva));return true;}
     }else{
      int64 shift=gobjects_shift(b,o);
      if(shift<0)continue;
      if(verify_gobjects(sections[s].start+at+o,static_cast<uint64>(shift))){
       gobjects_rva=sections[s].start+at+o-base;gobjects_auto=true;
       println("[ue-dump] GObjects auto-located, RVA "+hex64(gobjects_rva)+" shift="+std::to_string(gobjects_field_shift)+" item_offset="+std::to_string(item_object_offset));
       return true;
      }
     }
    }
    at+=want>0x40?want-0x40:want;
   }
  }
 }
 return false;
}
bool auto_locate(){
 gnames_auto=false;gobjects_auto=false;
 bool ok_names=gnames_rva!=0,ok_objects=gobjects_rva!=0;
 if(!ok_names)ok_names=scan_sections_for(true);
 if(!ok_objects)ok_objects=scan_sections_for(false);
 if(ok_names&&ok_objects)return true;
 std::string missing=!ok_names&&!ok_objects?"GNames and GObjects":(!ok_names?"GNames":"GObjects");
 last_error="Auto-locate failed for "+missing+"; set gnames_rva/gobjects_rva in pcx-ue-sdk-dumper.cfg";
 return false;
}

std::map<std::string,int64> header_index;
std::map<std::string,std::vector<FunctionRecord>> header_functions;
std::map<std::string,bool> header_visited,header_duplicates;
std::vector<TypeRecord> header_types;
std::string header_text="";
uint64 duplicate_type_records=0,duplicate_enum_records=0;

std::string identifier(std::string value){
 if(value.empty())value="Unnamed";for(uint64 i=0;i<value.size();i+=1){char c=value[i];bool ok=c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||c=='_';if(!ok)value[i]='_';}
 if(value[0]>='0'&&value[0]<='9')value="_"+value;
 std::vector<std::string> keywords={"class","struct","namespace","template","typename","public","private","protected","virtual","operator","new","delete","return","void","int","float","double","bool","char","long","short","const","static","extern","inline","union","enum","using","this","true","false","nullptr"};
 for(uint64 i=0;i<keywords.size();i+=1)if(value==keywords[i])return value+"_";return value;
}
void prepare_header(){
 header_index.clear();header_functions.clear();header_visited.clear();header_duplicates.clear();header_types.clear();header_text="";duplicate_type_records=0;
 for(uint64 i=0;i<types.size();i+=1){
  std::string n=types[i].name;
  if(!header_index.contains(n)){header_index[n]=header_types.size();header_types.push_back(types[i]);}
  else{duplicate_type_records+=1;header_duplicates[n]=true;TypeRecord& old=header_types[header_index[n]];if(types[i].fields.size()>old.fields.size()||types[i].fields.size()==old.fields.size()&&types[i].size>old.size)old=types[i];}
 }
 for(uint64 i=0;i<functions.size();i+=1)header_functions[functions[i].owner_class].push_back(functions[i]);
}
bool is_actor(std::string n){
 std::map<std::string,bool> seen;
 while(!n.empty()&&!seen.contains(n)){
  if(n=="Actor")return true;seen[n]=true;if(!header_index.contains(n))return false;n=header_types[header_index[n]].super_name;
 }return false;
}
std::string type_name(const std::string& n,const std::string& kind){
 if(n.empty())return "void";if(kind=="ScriptStruct")return "F"+identifier(n);if(kind=="Enum")return "E"+identifier(n);return std::string(is_actor(n)?"A":"U")+identifier(n);
}
std::string primitive(const std::string& kind){
 if(kind=="FloatProperty")return "float";if(kind=="DoubleProperty")return "double";if(kind=="IntProperty")return "int32_t";
 if(kind=="Int64Property")return "int64_t";if(kind=="Int16Property")return "int16_t";if(kind=="Int8Property")return "int8_t";
 if(kind=="UIntProperty")return "uint32_t";if(kind=="UInt64Property")return "uint64_t";if(kind=="UInt16Property")return "uint16_t";
 if(kind=="UInt8Property"||kind=="ByteProperty")return "uint8_t";if(kind=="BoolProperty")return "bool";
 if(kind=="StrProperty")return "FString";if(kind=="NameProperty")return "FName";if(kind=="TextProperty")return "FText";return "";
}
std::string relation_cpp(const Relation& r){
 std::string target=!r.target_name.empty()?r.target_name:r.name;
 if(r.field_class=="ObjectProperty"||r.field_class=="ClassProperty")return !target.empty()?type_name(target,"Class")+"*":"void*";
 if(r.field_class=="StructProperty")return !target.empty()?type_name(target,"ScriptStruct"):"void*";
 if(r.field_class=="EnumProperty")return !target.empty()?type_name(target,"Enum"):"uint8_t";return primitive(r.field_class);
}
std::string field_cpp(const Field& f){
 uint64 count=f.relations.size();
 if(f.field_class=="ArrayProperty"||f.field_class=="SetProperty"){
  std::string inner=count>0?relation_cpp(f.relations[count-1]):"uint8_t";if(inner.empty())inner="uint8_t";return std::string(f.field_class=="ArrayProperty"?"TArray<":"TSet<")+inner+">";
 }
 if(f.field_class=="MapProperty"){
  std::string key=count>0?relation_cpp(f.relations[0]):"uint8_t",val=count>1?relation_cpp(f.relations[count-1]):"uint8_t";
  if(key.empty())key="uint8_t";if(val.empty())val="uint8_t";return "TMap<"+key+", "+val+">";
 }
 if(f.field_class=="ObjectProperty"||f.field_class=="ClassProperty"){
  if(count==0)return f.field_class=="ClassProperty"?"UClass*":"void*";std::string target=!f.relations[0].target_name.empty()?f.relations[0].target_name:f.relations[0].name;
  return !target.empty()?type_name(target,"Class")+"*":"void*";
 }
 if(f.field_class=="StructProperty")return count>0?type_name(f.relations[0].name,"ScriptStruct"):"void*";
 if(f.field_class=="EnumProperty")return count>0?type_name(f.relations[0].name,"Enum"):"uint8_t";
 if(f.field_class=="DelegateProperty")return "FScriptDelegate";if(f.field_class=="WeakObjectProperty")return "TWeakObjectPtr<UObject>";
 if(f.field_class=="SoftObjectProperty")return "TSoftObjectPtr<UObject>";return primitive(f.field_class);
}
void header_field(const Field& f){
 std::string type=field_cpp(f),comment="";if(type.empty()){type="std::array<uint8_t, "+std::to_string(f.element_size)+">";comment=" // unresolved: "+f.field_class;}
 header_text+="    "+type+" "+identifier(f.name);if(f.array_dim>1)header_text+="["+std::to_string(f.array_dim)+"]";header_text+=";"+comment+"\n";
}
void header_function(const FunctionRecord& f){
 std::string return_type="void";for(uint64 i=0;i<f.base.fields.size();i+=1)if(f.base.fields[i].name=="ReturnValue"){return_type=field_cpp(f.base.fields[i]);if(return_type.empty())return_type="void";}
 std::string params="";for(uint64 i=0;i<f.base.fields.size();i+=1){const Field& p=f.base.fields[i];if(p.name=="ReturnValue"||(p.flags&0x80)==0)continue;std::string type=field_cpp(p);if(type.empty())type="void*";if(!params.empty())params+=", ";params+=type+" "+identifier(p.name);}
 header_text+="    "+return_type+" "+identifier(f.base.name)+"("+params+");\n";
}
void header_enum(const EnumRecord& e){
 header_text+="enum class "+type_name(e.name,"Enum")+" : int64_t {\n";
 if(e.members.size()==0)header_text+="    // Enum member layout unresolved; see sdk-enums.jsonl.\n";
 std::map<std::string,bool> used;
 for(uint64 i=0;i<e.members.size();i+=1){
  std::string n=e.members[i].name;int64 split=-1;for(uint64 j=0;j+1<n.size();j+=1)if(n[j]==':'&&n[j+1]==':')split=j;
  if(split>=0)n=n.substr(split+2);n=identifier(n);if(used.contains(n))n+="_"+std::to_string(i);used[n]=true;
  header_text+="    "+n+" = "+std::to_string(e.members[i].value)+",\n";
 }
 header_text+="};\n\n";
}
void header_type_body(TypeRecord& r){
 std::string n=type_name(r.name,r.kind),super="";if(!r.super_name.empty())super=type_name(r.super_name,header_index.contains(r.super_name)?header_types[header_index[r.super_name]].kind:"Class");
 if(header_duplicates.contains(r.name))header_text+="// Multiple runtime objects share this name; richest exported layout selected.\n";
 header_text+="struct "+n+(super.empty()?"":" : "+super)+" {\n";uint64 cursor=0;
 if(header_index.contains(r.super_name))cursor=header_types[header_index[r.super_name]].size;
 std::vector<Field> sorted=r.fields;
 for(uint64 i=0;i<sorted.size();i+=1)for(uint64 j=i+1;j<sorted.size();j+=1)if(sorted[j].offset<sorted[i].offset||sorted[j].offset==sorted[i].offset&&sorted[j].address<sorted[i].address){Field temp=sorted[i];sorted[i]=sorted[j];sorted[j]=temp;}
 for(uint64 i=0;i<sorted.size();i+=1){Field& f=sorted[i];if(f.offset>cursor)header_text+="    uint8_t pad_"+hex_min(cursor).substr(2)+"["+std::to_string(f.offset-cursor)+"];\n";header_field(f);uint64 end=f.offset+f.element_size*f.array_dim;if(end>cursor)cursor=end;}
 if(r.size>cursor)header_text+="    uint8_t pad_"+hex_min(cursor).substr(2)+"["+std::to_string(r.size-cursor)+"];\n";
 if(header_functions.contains(r.name))for(uint64 i=0;i<header_functions[r.name].size();i+=1)header_function(header_functions[r.name][i]);
 header_text+="};\n\n";
}
void header_emit_type(const std::string& n){
 if(header_visited.contains(n)||!header_index.contains(n))return;header_visited[n]=true;TypeRecord& r=header_types[header_index[n]];
 if(header_index.contains(r.super_name))header_emit_type(r.super_name);
 for(uint64 i=0;i<r.fields.size();i+=1)for(uint64 j=0;j<r.fields[i].relations.size();j+=1){Relation& rel=r.fields[i].relations[j];if((r.fields[i].field_class=="StructProperty"||rel.field_class=="StructProperty")&&header_index.contains(rel.name))header_emit_type(rel.name);}
 header_type_body(r);
}
bool generate_header(){
 set_status("Header","Generating SDK.hpp");prepare_header();
 header_text="#pragma once\n// Generated by PCX UeSdkDumper. Reflection reference only; verify runtime ABI before use.\n#include <array>\n#include <cstdint>\n#include <string>\n#include <vector>\n#include <map>\n#include <set>\n\n";
 header_text+="using FString = std::string;\nusing FName = std::string;\nusing FText = std::string;\n";
 if(!header_index.contains("Class"))header_text+="using UClass = void;\n";if(!header_index.contains("Object"))header_text+="using UObject = void;\n";
 header_text+="\ntemplate<typename T> using TArray = std::vector<T>;\ntemplate<typename K, typename V> using TMap = std::map<K, V>;\ntemplate<typename T> using TSet = std::set<T>;\ntemplate<typename T> struct TWeakObjectPtr {};\ntemplate<typename T> struct TSoftObjectPtr {};\n";
 if(!header_index.contains("ScriptDelegate"))header_text+="struct FScriptDelegate {};\n";header_text+="\n";
 std::map<std::string,std::string> external;std::vector<std::string> external_names;
 for(uint64 i=0;i<header_types.size();i+=1){
  TypeRecord& r=header_types[i];if(!r.super_name.empty()&&!header_index.contains(r.super_name)&&!external.contains(r.super_name)){external[r.super_name]="Class";external_names.push_back(r.super_name);}
  for(uint64 j=0;j<r.fields.size();j+=1)for(uint64 k=0;k<r.fields[j].relations.size();k+=1){Relation& rel=r.fields[j].relations[k];std::string target=!rel.target_name.empty()?rel.target_name:rel.name;
   if(target.empty()||header_index.contains(target)||target=="Object"||target=="Class"||external.contains(target))continue;std::string kind=rel.field_class=="UnknownProperty"?r.fields[j].field_class:rel.field_class;external[target]=kind;external_names.push_back(target);
  }
 }
 for(uint64 i=0;i<header_types.size();i+=1){TypeRecord& r=header_types[i];header_text+="struct "+type_name(r.name,r.kind)+";\n";}
 for(uint64 i=0;i<external_names.size();i+=1){std::string n=external_names[i],kind=external[n];if(kind=="EnumProperty")header_text+="enum class E"+identifier(n)+" : int64_t;\n";else header_text+="struct "+std::string(kind=="StructProperty"?"F":"U")+identifier(n)+";\n";}
 header_text+="\n";
 std::map<std::string,bool> emitted_enums;
 for(uint64 i=0;i<enums.size();i+=1){if(emitted_enums.contains(enums[i].name)){duplicate_enum_records+=1;continue;}emitted_enums[enums[i].name]=true;header_enum(enums[i]);}
 for(uint64 i=0;i<header_types.size();i+=1)header_emit_type(header_types[i].name);
 return write_text(output_dir+"/SDK.hpp",header_text);
}

void run_dump(uint64 target_pid,const std::string& target_name){
 dump_running.store(1);dump_failed=false;error_count=0;unresolved_enums=0;error_items.clear();errors_json="[]";last_error="";output_dir="";
 gobjects_field_shift=0;item_object_offset=8;module_size=0;gnames_auto=false;gobjects_auto=false;sections.clear();
 calls=0;bytes_read=0;name_cache.clear();object_name_cache.clear();field_class_cache.clear();name_block_pointer_cache.clear();name_block_cache.clear();
 try{
  set_status("Starting","PID "+std::to_string(target_pid));owner=ref_process(static_cast<uint32>(target_pid));
  if(!owner.alive()||owner.pid()!=target_pid){last_error="Selected process is no longer available";dump_failed=true;}
  if(!dump_failed){pid=target_pid;module_name=target_name;base=owner.base_address();load_config();
   {lock_guard g=lock_guard(state_lock);trace.profile_root=output_root;trace.profile_functions=include_functions;trace.profile_enums=include_enums;}
   if(!pointer(base)){last_error="Invalid module base";dump_failed=true;}}
  if(!dump_failed&&(gnames_rva==0||gobjects_rva==0)){set_status("Starting","Auto-locating GNames/GObjects");if(!auto_locate())dump_failed=true;}
  if(!dump_failed&&!validate_pe())dump_failed=true;
  if(!dump_failed&&!prepare_output())dump_failed=true;
  if(!dump_failed&&!scan_objects())dump_failed=true;
  if(!dump_failed){export_types();export_functions();export_enums();}
  if(!dump_failed&&!generate_header())add_error("SDK.hpp","header write/readback failed");
  if(!dump_failed){
   save_errors();
   std::string report="{\n \"type_records\": "+std::to_string(types.size())+",\n \"types\": "+std::to_string(types.size()-duplicate_type_records)+
    ",\n \"duplicate_type_records\": "+std::to_string(duplicate_type_records)+",\n \"functions\": "+std::to_string(functions.size())+
    ",\n \"enums\": "+std::to_string(enums.size())+",\n \"duplicate_enum_records\": "+std::to_string(duplicate_enum_records)+
    ",\n \"unresolved_enums\": "+std::to_string(unresolved_enums)+",\n \"errors\": "+std::to_string(error_count)+"\n}\n";
   if(!write_text(output_dir+"/sdk-generation-report.json",report))add_error("sdk-generation-report.json","write/readback failed");
   std::string manifest="{\n \"tool\": \"PCX UeSdkDumper\",\n \"version\": 1,\n \"read_only_external\": true,\n \"pid\": "+std::to_string(pid)+
    ",\n \"module\": "+q(module_name)+",\n \"module_base\": "+q(hex64(base))+",\n \"gnames_rva\": "+q(hex64(gnames_rva))+",\n \"gobjects_rva\": "+q(hex64(gobjects_rva))+
    ",\n \"gnames_source\": "+q(gnames_auto?"auto-located":"config")+",\n \"gobjects_source\": "+q(gobjects_auto?"auto-located":"config")+
    ",\n \"gobjects_field_shift\": "+std::to_string(gobjects_field_shift)+",\n \"fuobject_item_object_offset\": "+std::to_string(item_object_offset)+
    ",\n \"types\": "+std::to_string(types.size())+",\n \"functions\": "+std::to_string(functions.size())+",\n \"enums\": "+std::to_string(enums.size())+
    ",\n \"unresolved_enums\": "+std::to_string(unresolved_enums)+",\n \"errors\": "+std::to_string(error_count)+",\n \"rvm_calls\": "+std::to_string(calls)+
    ",\n \"bytes_read\": "+std::to_string(bytes_read)+",\n \"output_directory\": "+q(output_dir)+"\n}\n";
   if(!write_text(output_dir+"/manifest.json",manifest))add_error("manifest.json","write/readback failed");save_errors();
  }
  std::vector<std::string> written;
  if(!output_dir.empty()){
   for(const std::string& filename:std::vector<std::string>{"SDK.hpp","sdk-types.jsonl","sdk-functions.jsonl","sdk-enums.jsonl","manifest.json","Objects.txt","sdk-generation-report.json","sdk-errors.json"}){
    try{if(std::filesystem::exists(output_dir+"/"+filename))written.push_back(filename);}catch(...){}
   }
  }
  {lock_guard g=lock_guard(state_lock);trace.files=written;trace.directory=output_dir;}
  record_type_count(types.size());
  if(dump_failed)set_status("Error",last_error);
  else set_status("Done",output_dir+" | errors="+std::to_string(error_count)+" unresolved_enums="+std::to_string(unresolved_enums));
 }catch(...){set_status("Error","Unhandled dump exception");}
 println("[ue-dump] "+target_name+" (PID "+std::to_string(target_pid)+") | "+status_text());
 owner=proc_t();dump_running.store(0);
}

bool search_key_pressed(int64 code){
 if(code<0||code>255)return false;bool down=key_down(code),pressed=down&&!key_previous[code];key_previous[code]=down;return pressed;
}
void search_changed(){
 filter_dirty=true;page=0;
}
void search_append(const std::string& text){if(search_text.size()<96){search_text+=text;search_changed();}}
void handle_search_input(){
 if(!search_active||dump_running.load()!=0)return;
 if(search_key_pressed(0x2e)){search_text="";search_changed();}
 if(search_key_pressed(0x08)&&!search_text.empty()){search_text=search_text.substr(0,search_text.size()-1);search_changed();}
 for(int64 code=0x41;code<=0x5a;code+=1)if(search_key_pressed(code))search_append(std::string(1,static_cast<char>(code)));
 for(int64 code=0x30;code<=0x39;code+=1)if(search_key_pressed(code))search_append(std::string(1,static_cast<char>(code)));
 for(int64 code=0x60;code<=0x69;code+=1)if(search_key_pressed(code))search_append(std::string(1,static_cast<char>(code-0x30)));
 if(search_key_pressed(0x20))search_append(" ");
 if(search_key_pressed(0xbe))search_append(".");
 if(search_key_pressed(0xbd))search_append(key_down(0x10)?"_":"-");
}
std::vector<int64> visible_processes(){
 std::vector<int64> visible;std::string needle=lower(search_text);
 for(int64 i:order){
  if(needle.empty()||lower(processes[i].title).find(needle)!=std::string::npos||lower(processes[i].name).find(needle)!=std::string::npos||std::to_string(processes[i].pid).find(search_text)!=std::string::npos)visible.push_back(i);
 }return visible;
}
int64 regular_face=0,title_face=0;
int64 menu_font(const std::string& filename,const std::string& fallback){
 try{
  int64 face=render::create_font("fonts/nunito/"+filename,24.0,true,false,{});
  if(face!=0)return face;
 }catch(...){}
 try{
  int64 face=render::create_font("C:/Windows/Fonts/"+fallback,24.0,true,false,{});
  if(face!=0)return face;
 }catch(...){}
 return render::get_font18();
}
bool contains_point(vec2 point,float64 x,float64 y,float64 width,float64 height){
 return point.x>=x&&point.x<x+width&&point.y>=y&&point.y<y+height;
}
// All transitions sample the same monotonic clock once per UI frame.
float64 lerp_value(float64 current,float64 dest,float64 weight){
 return current+(dest-current)*weight;
}
struct Motion {
 float64 current=0,to=0;
 uint64 sampled=0,time_constant_us=1;
 float64 value(uint64 now){
  if(now<=sampled)return current;
  if(current!=to){
   float64 dt=static_cast<float64>(now-sampled);
   float64 weight=1.0-std::exp(-dt/static_cast<float64>(time_constant_us));
   current=lerp_value(current,to,weight);
   if(std::abs(to-current)<0.0005)current=to;
  }
  sampled=now;
  return current;
 }
 void target(float64 dest,uint64 now,uint64 response_us){
  if(dest==to)return;
  value(now);to=dest;time_constant_us=response_us;
 }
 void snap(float64 dest,uint64 now){current=dest;to=dest;sampled=now;}
};
uint64 frame_time=0,content_started=0;
int64 painted_tab=-1,painted_target=-1;
Motion search_motion,tab_motion,result_focus;
int64 focus_first=-1;
float64 layer_alpha=1;
color layer_tint(color c){
 if(layer_alpha>=1)return c;
 return color(c.r,c.g,c.b,static_cast<uint8>(c.a*layer_alpha+0.5));
}
struct WindowPosition {
 float64 x=0,y=0,grab_x=0,grab_y=0;
 bool placed=false,dragging=false;
 void layout(vec2 view,float64 w,float64 h){
  if(!placed){x=(view.x-w)*0.5;y=(view.y-h)*0.5;}
  if(x<0)x=0;if(x>view.x-w)x=view.x-w;
  if(y<0)y=0;if(y>view.y-h)y=view.y-h;
 }
 void update(vec2 mouse,vec2 view,float64 w,float64 h,bool down,bool start){
  layout(view,w,h);
  if(start){dragging=true;grab_x=mouse.x-x;grab_y=mouse.y-y;}
  if(!down)dragging=false;
  if(dragging){placed=true;x=mouse.x-grab_x;y=mouse.y-grab_y;layout(view,w,h);}
 }
};
WindowPosition window_pos;
void fill(float64 x,float64 y,float64 width,float64 height,color tint,float64 radius){
 render::draw_rect_filled(vec2(x,y),vec2(width,height),layer_tint(tint),radius,15);
}
void label(const std::string& value,float64 x,float64 y,float64 px,color tint,int64 face){
 render::draw_text(value,vec2(x,y),layer_tint(tint),face,0,color(0,0,0,0),0.0,px);
}
std::string fit_label(const std::string& value,float64 width,float64 px,int64 face){
 if(render::get_text_size(face,value,px).x<=width)return value;
 uint64 low=0,high=value.size();
 while(low<high){
  uint64 middle=(low+high+1)/2;
  uint64 end=middle;
  while(end>0&&end<value.size()&&(static_cast<uint8>(value[end])&0xc0)==0x80)end-=1;
  if(render::get_text_size(face,value.substr(0,end)+"...",px).x<=width)low=middle;
  else high=middle-1;
 }
 while(low>0&&low<value.size()&&(static_cast<uint8>(value[low])&0xc0)==0x80)low-=1;
 return value.substr(0,low)+"...";
}
color canvas(){return color(23,17,29,255);}
color surface(){return color(38,27,45,255);}
color raised(){return color(60,42,71,255);}
color border(){return color(85,62,96,255);}
color ink(){return color(248,238,250,255);}
color muted(){return color(189,163,197,255);}
color amber(){return color(255,183,103,255);}
color lilac(){return color(159,120,174,255);}
void rule(float64 x,float64 y,float64 width){fill(x,y,width,1,border(),0);}
void stroke(float64 x1,float64 y1,float64 x2,float64 y2,color tint,float64 weight){
 render::draw_line(vec2(x1,y1),vec2(x2,y2),layer_tint(tint),weight);
}
void file_symbol(float64 x,float64 y,color tint){
 stroke(x,y,x+7,y,tint,1);stroke(x+7,y,x+11,y+4,tint,1);
 stroke(x+11,y+4,x+11,y+13,tint,1);stroke(x+11,y+13,x,y+13,tint,1);stroke(x,y+13,x,y,tint,1);
 stroke(x+7,y,x+7,y+4,tint,1);stroke(x+7,y+4,x+11,y+4,tint,1);
}
void panel(float64 x,float64 y,float64 w,float64 h,color bg){
 fill(x,y,w,h,border(),5);fill(x+1,y+1,w-2,h-2,bg,4);
}
void center_text(const std::string& s,float64 x,float64 y,float64 w,float64 h,float64 px,color tint,int64 face){
 vec2 extent=render::get_text_size(face,s,px);
 label(s,std::floor(x+(w-extent.x)*0.5+0.5),std::floor(y+(h-extent.y)*0.5+0.5),px,tint,face);
}
void right_label(const std::string& s,float64 right,float64 y,float64 px,color tint){
 label(s,right-render::get_text_size(regular_face,s,px).x,y,px,tint,regular_face);
}
std::map<std::string,Motion> button_hover;
std::string button_scope="header";
bool buttons_interactive=true;
color mix_color(color a,color b,float64 t){
 return color(static_cast<uint8>(a.r+(static_cast<float64>(b.r)-a.r)*t+0.5),
              static_cast<uint8>(a.g+(static_cast<float64>(b.g)-a.g)*t+0.5),
              static_cast<uint8>(a.b+(static_cast<float64>(b.b)-a.b)*t+0.5),255);
}
bool menu_button(const std::string& s,float64 x,float64 y,float64 w,vec2 mouse,bool pressed,bool enabled,bool primary){
 bool hit=buttons_interactive&&contains_point(mouse,x,y,w,32);
 std::string id=button_scope+s;
 button_hover[id].target(enabled&&hit?1:0,frame_time,37000);
 float64 glow=button_hover[id].value(frame_time);
 color bg=mix_color(surface(),raised(),glow),fg=enabled?ink():muted();
 if(primary&&enabled){bg=mix_color(amber(),color(255,211,159,255),glow);fg=canvas();}
 float64 inset=enabled&&hit&&key_down(vk::lbutton)?1:0;
 panel(x+inset,y+inset,w-2*inset,32-2*inset,bg);
 center_text(s,x,y,w,32,15,fg,title_face);
 return enabled&&hit&&pressed;
}
std::string elapsed(uint64 us){
 uint64 ms=us/1000;
 if(ms<1000)return std::to_string(ms)+" ms";
 return std::to_string(ms/1000)+"."+std::to_string(ms%1000/100)+std::to_string(ms%100/10)+" s";
}
bool inspector_page=false;
int64 cursor_row=0,tab_index=0,expanded_step=-1,trace_page=-1,file_page=0;
uint64 finished_run=0,run_number=0;
void choose_process(int64 index,bool narrow){
 if(selected!=index){
  selected=index;set_status("Selected",processes[index].name);
  expanded_step=-1;trace_page=-1;tab_index=0;file_page=0;
 }
 if(narrow)inspector_page=true;
}
void close_search(){
 search_active=false;search_motion.target(0,frame_time,24500);
}
void open_search(){
 search_text="";filter_dirty=true;cursor_row=0;page=0;search_active=true;
 search_motion.target(1,frame_time,35000);
}
void update_filter(){
 if(filter_dirty){filtered=visible_processes();filter_dirty=false;cursor_row=0;page=0;focus_first=-1;}
}
void process_icon(const ProcessEntry& entry,float64 x,float64 y,float64 size){
 if(!entry.icon_key.empty()){
  if(icon_textures.find(entry.icon_key)==icon_textures.end()){
   int64 handle=0;
   try{handle=render::load_texture("pcx-app-icons/"+entry.icon_key+".png");}catch(...){}
   icon_textures[entry.icon_key]=handle;
  }
  int64 handle=icon_textures[entry.icon_key];
  if(handle!=0){render::draw_texture(handle,0,vec2(x,y),vec2(size,size),layer_tint(color(255,255,255,255)));return;}
 }
 fill(x,y,size,size,raised(),4);fill(x+4,y+5,size-8,size-10,muted(),1);fill(x+5,y+8,size-10,size-14,raised(),0);
}
void search_dialog(float64 x,float64 y,float64 w,float64 h,vec2 mouse,bool pressed,bool enter,bool up,bool next,bool narrow){
 if(search_active){handle_search_input();update_filter();}
 float64 dw=w>580?560:w-16;
 int64 cap=static_cast<int64>((h-100)/32);if(cap>6)cap=6;if(cap<1)cap=1;
 int64 total=static_cast<int64>(filtered.size());if(cap>total&&total>0)cap=total;if(total==0)cap=1;
 float64 dh=80+32*cap,left=x+(w-dw)*0.5,top=y+(h-dh)*0.5+16*(1-layer_alpha);
 if(up&&cursor_row>0)cursor_row-=1;if(next&&cursor_row+1<total)cursor_row+=1;
 fill(x,y,w,h,color(9,5,14,175),6);panel(left,top,dw,dh,surface());
 panel(left+10,top+9,dw-20,33,raised());
 label(fit_label(search_text.empty()?"Search by name or PID":search_text+"|",dw-72,16,regular_face),left+21,top+16,16,ink(),regular_face);
 right_label("Esc",left+dw-20,top+17,13,muted());
 if(pressed&&(!contains_point(mouse,left,top,dw,dh)||contains_point(mouse,left+dw-50,top+8,38,33))){close_search();return;}
 int64 first=cursor_row>=cap?cursor_row-cap+1:0;
 if(total>0){
  float64 row=static_cast<float64>(cursor_row-first);
  if(focus_first!=first){result_focus.snap(row,frame_time);focus_first=first;}
  result_focus.target(row,frame_time,38000);
  float64 fy=top+48+32*result_focus.value(frame_time);
  fill(left+10,fy,dw-20,30,amber(),4);fill(left+11,fy+1,dw-22,28,raised(),3);
 }
 for(int64 r=0;r<cap&&first+r<total;r+=1){
  int64 idx=filtered[first+r];float64 ry=top+48+r*32;
  bool hit=contains_point(mouse,left+10,ry,dw-20,31);
  if(hit&&first+r!=cursor_row)fill(left+12,ry+6,2,18,lilac(),1);
  ProcessEntry entry=processes[idx];process_icon(entry,left+16,ry+5,20);
  label(fit_label(entry.title.empty()?entry.name:entry.title,dw-128,15,regular_face),left+44,entry.title.empty()?ry+6:ry,15,ink(),regular_face);
  if(!entry.title.empty())label(fit_label(entry.name,dw-128,12,regular_face),left+44,ry+16,12,muted(),regular_face);
  right_label(std::to_string(processes[idx].pid),left+dw-20,ry+7,14,muted());
  if(pressed&&hit){choose_process(idx,narrow);reveal_selected=true;close_search();return;}
 }
 if(total==0)label("No matching processes",left+20,top+53,15,muted(),regular_face);
 rule(left+10,top+dh-29,dw-20);
 label("Up / Down   Navigate",left+16,top+dh-23,13,muted(),regular_face);
 right_label("Enter   Select",left+dw-16,top+dh-23,13,ink());
 if(enter&&total>0){choose_process(filtered[cursor_row],narrow);reveal_selected=true;close_search();}
}
void overview(float64 x,float64 y,float64 w,float64 h,bool busy,RunView& run){
 bool small=h<170;float64 row=small?(h-22)/4:(h-45)/5;if(row>48)row=48;
 float64 ph=small?h:(h<390?h:390);panel(x,y,w,ph,surface());label("Export profile",x+9,y+4,small?14:18,ink(),title_face);
 float64 top=y+(small?20:34),mid=x+w*0.45;
 for(int64 i=0;i<4;i+=1){
  float64 ry=top+i*row;rule(x+8,ry,w-16);
  std::string key=i==0?"Types":(i==1?"Functions":(i==2?"Enums":"Output directory"));
  std::string val="Included";
  if(i==3)val=busy?run.profile_root:output_root;
  if((i==1&&!(busy?run.profile_functions:include_functions))||(i==2&&!(busy?run.profile_enums:include_enums)))val="Excluded";
  float64 px=small?12:15;
  label(key,x+10,ry+(row-px)*0.5,px,ink(),title_face);
  label(fit_label(val,x+w-mid-12,px,regular_face),mid,ry+(row-px)*0.5,px,muted(),regular_face);
 }
 float64 fy=top+row*4;
 if(fy+45<y+ph){
  rule(x+8,fy,w-16);file_symbol(x+15,fy+9,muted());label("SDK.hpp",x+35,fy+8,14,ink(),regular_face);
  file_symbol(x+15,fy+30,muted());label("manifest.json",x+35,fy+29,14,ink(),regular_face);
 }
}
void trace_view(RunView& run,float64 x,float64 y,float64 w,float64 h,vec2 mouse,bool press){
 if(run.steps.empty()){label("Waiting for the first stage",x+4,y+8,15,muted(),regular_face);return;}
 int64 count=static_cast<int64>(run.steps.size());
 int64 focus=expanded_step>=0&&expanded_step<count?expanded_step:count-1;
 int64 cap=static_cast<int64>((h-61)/21);if(cap<1)cap=1;if(cap>6)cap=6;
 int64 pg=trace_page<0?focus/cap:trace_page;if(pg*cap>=6)pg=5/cap;
 float64 top=y+23,row=(h-57)/cap;if(row>62)row=62;if(row<15)row=15;
 float64 gx=x+(w<320?57:84),gw=x+w-gx-7;
 uint64 now=run.ended==0?static_cast<uint64>(mono_us()):run.ended;
 uint64 span=now>run.started?now-run.started:1;
 uint64 unit=1000;
 while(unit<1000000000000ULL&&unit*10<span/4)unit*=10;
 if(unit*4<span)unit*=2;if(unit*4<span)unit=unit/2*5;if(unit*4<span)unit*=2;
 uint64 axis=((span+unit-1)/unit)*unit;if(axis==0)axis=1;
 int64 slots=6-pg*cap;if(slots>cap)slots=cap;
 for(uint64 tick=0;tick<=axis;tick+=unit){
  float64 tx=gx+gw*static_cast<float64>(tick)/axis;
  fill(tx,top,1,row*slots,border(),0);
  if(tick<axis){
   label(tick==0?"0 s":elapsed(tick),tx+2,y+4,13,muted(),regular_face);
   for(int64 j=1;j<4;j+=1){float64 minor=tx+gw*static_cast<float64>(unit)/axis*j/4;if(minor<gx+gw)fill(minor,top-3,1,4,muted(),0);}
  }else right_label(elapsed(axis),x+w-6,y+4,13,muted());
 }
 for(int64 r=0;r<slots;r+=1){
  int64 i=pg*cap+r;float64 ry=top+r*row;rule(x,ry,w);
  std::string stage=i==0?"Setup":(i==1?"Objects":(i==2?"Types":(i==3?"Functions":(i==4?"Enums":"Header"))));
  label(stage,x+3,ry+(row-15)*0.5,14,i<count?ink():muted(),title_face);
  if(i>=count)continue;
  TraceStep step=run.steps[i];
  if(press&&contains_point(mouse,x,ry,w,row)){expanded_step=expanded_step==i?-1:i;focus=expanded_step<0?count-1:expanded_step;}
  uint64 end=step.end==0?now:step.end;
  float64 bx=gx+gw*static_cast<float64>(step.start-run.started)/axis;
  float64 bw=gw*static_cast<float64>(end-step.start)/axis;if(bw<3)bw=3;if(bx+bw>gx+gw)bx=gx+gw-bw;
  color bg=step.failed?color(207,105,115,255):(step.end==0?amber():lilac());
  float64 bh=row>28?22:row-5;
  float64 by=ry+(row-bh)*0.5;fill(bx,by,bw,bh,bg,3);
  if(step.end==0&&bw>=6){
   float64 phase=static_cast<float64>((now-step.start)%320000)/320000.0*9.0;
   float64 slant=bh-4;
   for(float64 q=bx-slant+phase;q<bx+bw-2;q+=9){
    float64 a=q<bx+2?bx+2:q,b=q+slant>bx+bw-2?bx+bw-2:q+slant;
    if(b>a)stroke(a,by+bh-2-(a-q),b,by+bh-2-(b-q),color(175,105,53,255),1);
   }
  }
  std::string dur=elapsed(end-step.start);
  if(render::get_text_size(title_face,dur,13).x+7<bw)center_text(dur,bx,ry,bw,row,13,canvas(),title_face);
 }
 if(run.ended==0){
  float64 px=gx+gw*static_cast<float64>(span)/axis;
  for(float64 py=top;py<top+row*slots-3;py+=7)fill(px,py,1,3,amber(),0);
 }
 float64 dy=top+row*slots+3;TraceStep current=run.steps[focus];
 std::string msg=current.failed||current.first_issue.empty()?current.message:current.first_issue;
 float64 space=cap<6?80:0;
 float64 dh=y+h-dy;if(dh>46)dh=46;
 if(dh>=24){panel(x,dy,w-space,dh,surface());}
 label(fit_label(current.name+"  /  "+msg,w-space-14,14,regular_face),x+7,dy+(dh>24?(dh-16)*0.5:3),14,amber(),regular_face);
 if(cap<6){
  if(menu_button("<",x+w-74,dy-1,32,mouse,press,pg>0,false))trace_page=pg-1;
  if(menu_button(">",x+w-37,dy-1,32,mouse,press,(pg+1)*cap<6,false))trace_page=pg+1;
 }
}
void files_view(RunView& run,float64 x,float64 y,float64 w,float64 h,vec2 mouse,bool press){
 bool tight=h<180;float64 heading=tight?19:29;
 std::string title=run.result=="Error"?"Run failed":(run.issue_total>0?"Completed with issues":"Export complete");
 center_text(title,x,y,w,heading+5,heading,ink(),title_face);
 std::string metrics=elapsed(run.ended-run.started)+"   /   "+std::to_string(run.type_count)+" type records   /   "+std::to_string(run.issue_total)+" issues";
 float64 my=y+heading+7;
 panel(x,my,w,tight?20:32,surface());center_text(fit_label(metrics,w-8,13,regular_face),x,my,w,tight?20:32,13,ink(),regular_face);
 float64 list=my+(tight?23:40),row=tight?18:30;
 if(!tight&&!run.directory.empty()){label(fit_label(run.directory,w-12,14,regular_face),x+7,list+1,14,muted(),regular_face);list+=24;}
 if(!tight){label("File",x+9,list+2,14,muted(),title_face);right_label("Format",x+w-9,list+2,14,muted());list+=25;}
 if(run.result=="Error"){label(fit_label(run.summary,w-6,14,regular_face),x+3,list,14,amber(),regular_face);list+=18;}
 int64 n=static_cast<int64>(run.files.size());
 if(n==0){if(list+17<=y+h)label("No output files",x+4,list,13,muted(),regular_face);return;}
 int64 per=static_cast<int64>((y+h-list)/row);
 bool paging=per<n;if(paging)per=static_cast<int64>((y+h-list-32)/row);
 if(per<1)per=1;int64 pages=(n+per-1)/per;if(file_page>=pages)file_page=pages-1;
 float64 parent_alpha=layer_alpha;
 for(int64 i=file_page*per;i<n&&i<(file_page+1)*per;i+=1){
  int64 row_index=i-file_page*per;
  uint64 delay=static_cast<uint64>(row_index)*23000;
  uint64 age=frame_time>=run.ended?frame_time-run.ended:0;
  float64 progress=age<=delay?0:(age>=delay+180000?1:1-std::exp(-static_cast<float64>(age-delay)/36000.0));
  layer_alpha=parent_alpha*lerp_value(0.35,1.0,progress);
  float64 ry=list+row_index*row+lerp_value(4,0,progress);
  std::string name=run.files[i];rule(x,ry,w);
  file_symbol(x+8,ry+3,muted());label(fit_label(name,w-85,14,regular_face),x+27,ry+2,14,ink(),regular_face);
  right_label(name.substr(name.find(".")+1),x+w-8,ry+2,13,muted());
 }
 layer_alpha=parent_alpha;
 if(paging){
  if(menu_button("<",x+w-74,y+h-31,32,mouse,press,file_page>0,false))file_page-=1;
  if(menu_button(">",x+w-37,y+h-31,32,mouse,press,file_page+1<pages,false))file_page+=1;
 }
}

void draw_process_menu(int64 data){
 if(loaded.load()==0)return;
 vec2 view=render::get_view_size(),mouse=get_mouse_pos();
 if(view.x<300||view.y<280){window_pos.dragging=false;sleep_us(16000);return;}
 if(regular_face==0||title_face==0){regular_face=render::get_font18();title_face=regular_face;if(!regular_face){sleep_us(16000);return;}}
 frame_time=static_cast<uint64>(mono_us());
 float64 w=view.x<850?view.x-16:view.x*0.9,h=view.y<500?view.y-16:view.y*0.88;
 if(w>1184)w=1184;if(h>770)h=770;
 window_pos.layout(view,w,h);
 bool narrow=w<720,tight=h<405;
 float64 pad=tight?10:16,head=tight?36:43;
 float64 split=narrow?w:w*0.26;if(!narrow&&split<216)split=216;
 bool busy=dump_running.load()!=0||dump_requested.load()!=0;
 bool down=key_down(vk::lbutton),pressed=down&&!mouse_down_previous;mouse_down_previous=down;
 bool enter=search_key_pressed(0x0d),up=search_key_pressed(0x26),next=search_key_pressed(0x28),esc=search_key_pressed(0x1b);
 bool modal=search_active||search_motion.value(frame_time)>0.001;
 bool header_hit=contains_point(mouse,window_pos.x,window_pos.y,w,head);
 bool header_button=narrow&&contains_point(mouse,window_pos.x+w-pad-82,window_pos.y+(head-32)*0.5,82,32);
 bool drag_click=pressed&&header_hit&&!header_button&&!modal;
 window_pos.update(mouse,view,w,h,down,drag_click);
 float64 x=window_pos.x,y=window_pos.y,top=y+head,bottom=y+h,nav=bottom-38;
 bool click=pressed&&!modal&&!window_pos.dragging;
 if(esc&&modal){if(search_active)close_search();click=false;}else if(esc&&narrow)inspector_page=false;
 bool shortcut=!search_active&&search_key_pressed(0x4b);
 if(!busy&&shortcut&&key_down(0x11)){open_search();click=false;}
 buttons_interactive=!modal&&!search_active&&!window_pos.dragging;button_scope="header";
 panel(x,y,w,h,canvas());rule(x,top,w);
 if(!narrow){
  color grip=window_pos.dragging?amber():(header_hit?muted():border());
  for(int64 dot=0;dot<5;dot+=1)fill(x+w*0.5-10+dot*5,y+head*0.5-1,2,3,grip,1);
 }
 float64 mark=x+pad,cy=y+head*0.5;
 render::draw_line(vec2(mark,cy-6),vec2(mark+15,cy+6),lilac(),5);
 render::draw_line(vec2(mark+1,cy+7),vec2(mark+18,cy-7),amber(),6);
 label("UE SDK Dumper",mark+29,y+(head-22)*0.5,20,ink(),title_face);
 if(narrow){
  if(menu_button(inspector_page?"Processes":"Inspector",x+w-pad-82,y+(head-32)*0.5,82,mouse,click,true,false)){inspector_page=!inspector_page;click=false;}
 }else right_label("Local workspace",x+w-pad,y+(head-16)*0.5,15,muted());
 if(!narrow)fill(x+split,top,1,h-head-2,border(),0);
 bool list=!narrow||!inspector_page,detail_visible=!narrow||inspector_page;
 if(list){
  button_scope="list";
  float64 left=x+pad,right=x+split-pad,inner=right-left;
  float64 sy=top+(tight?6:45),ly=sy+62,rh=tight?28:36;
  if(!tight)label("Processes",left,top+9,21,ink(),title_face);
  panel(left,sy,inner,31,surface());label("Search by name or PID",left+9,sy+7,14,muted(),regular_face);
  if(click&&!busy&&contains_point(mouse,left,sy,inner,32)){open_search();click=false;}
  label("Process",left+6,ly-23,13,muted(),regular_face);right_label("PID",right-6,ly-23,13,muted());
  int64 total=static_cast<int64>(processes.size()),rows=static_cast<int64>(browser_rows.size());
  int64 per=static_cast<int64>((nav-ly-4)/rh);if(per<1)per=1;
  if(reveal_selected){
   if(selected>=0&&selected<total){
    int64 group=processes[selected].group;
    if(!group_open[group]){group_open[group]=true;build_browser_rows();rows=static_cast<int64>(browser_rows.size());}
    for(int64 r=0;r<rows;r+=1)if(browser_rows[r]==selected){browser_cursor=r;page=r/per;break;}
   }
   reveal_selected=false;
  }
  int64 pages=rows==0?1:(rows+per-1)/per;if(page>=pages)page=pages-1;
  if(!search_active&&!modal&&!busy&&rows>0){
   if(up&&browser_cursor>0)browser_cursor-=1;
   if(next&&browser_cursor+1<rows)browser_cursor+=1;
   if(up||next)page=browser_cursor/per;
  }
  for(int64 i=page*per;i<rows&&i<(page+1)*per;i+=1){
   int64 idx=browser_rows[i];float64 ry=ly+(i-page*per)*rh;
   bool hit=contains_point(mouse,left,ry,inner,rh);
   bool activate=!modal&&!search_active&&!busy&&((click&&hit)||(enter&&browser_cursor==i));
   rule(left,ry+rh-1,inner);
   if(idx<0){
    int64 g=-idx-1;
    if((hit||i==browser_cursor)&&!modal)fill(left,ry,inner,rh-1,surface(),4);
    label(group_open[g]?"-":"+",left+5,ry+(rh-17)*0.5,16,amber(),title_face);
    label(group_name(g),left+22,ry+(rh-17)*0.5,14,ink(),title_face);
    right_label(std::to_string(group_count[g]),right-6,ry+(rh-16)*0.5,13,muted());
    if(activate){browser_cursor=i;group_open[g]=!group_open[g];build_browser_rows();break;}
   }else{
    ProcessEntry e=processes[idx];
    if(activate){browser_cursor=i;choose_process(idx,narrow);}
    if(idx==selected||(!modal&&(hit||browser_cursor==i)))fill(left,ry,inner,rh-1,idx==selected?color(75,46,81,255):surface(),4);
    if(idx==selected)fill(left,ry+2,3,rh-5,amber(),1);
    process_icon(e,left+7,ry+(rh-20)*0.5,20);
    bool two=!e.title.empty()&&rh>=33;
    label(fit_label(e.title.empty()?e.name:e.title,inner-86,15,regular_face),left+33,two?ry+1:ry+(rh-18)*0.5,15,ink(),regular_face);
    if(two)label(fit_label(e.name,inner-86,12,regular_face),left+33,ry+18,12,muted(),regular_face);
    right_label(std::to_string(e.pid),right-5,ry+(rh-16)*0.5,13,muted());
   }
  }


  label(std::to_string(total)+(inner>215?" processes":""),left,nav+8,13,muted(),regular_face);
  if(menu_button("<",right-151,nav,32,mouse,click,!busy&&page>0,false)){page-=1;browser_cursor=page*per;}
  if(menu_button(">",right-115,nav,32,mouse,click,!busy&&page+1<pages,false)){page+=1;browser_cursor=page*per;}
  if(menu_button("Refresh",right-74,nav,74,mouse,click,!busy,false)){enumerate_processes();cursor_row=0;tab_index=0;}
 }
 if(detail_visible){
  button_scope="detail";
  float64 left=(narrow?x:x+split)+pad,right=x+w-pad,inner=right-left;
  RunView run=read_trace();
  if(run.ended!=0&&run.started!=finished_run){finished_run=run.started;tab_index=2;file_page=0;}
  bool target=selected>=0&&selected<static_cast<int64>(processes.size());
  std::string name=target?(processes[selected].title.empty()?processes[selected].name:processes[selected].title):"Select a process";
  std::string status=busy?"Running":(target?"Ready":"Idle");
  if(!run.result.empty())status=run.result=="Error"?"Failed":(run.issue_total>0?"Completed with issues":"Completed");
  if(!tight){
   std::string identity=target?processes[selected].name+"  /  PID "+std::to_string(processes[selected].pid):"Workspace";
   if(run.started!=0||busy)identity="RUN "+std::to_string(run_number)+"  /  "+identity;
   label(fit_label(identity,inner,13,regular_face),left,top+8,13,muted(),regular_face);
  }
  float64 ny=top+(tight?4:27),ty=ny+(tight?25:39),body=ty+(tight?35:48);
  float64 sw=render::get_text_size(regular_face,status,14).x;
  label(fit_label(name,inner-sw-18,tight?18:26,title_face),left,ny,tight?18:26,ink(),title_face);
  fill(right-sw-12,ny+(tight?9:14),6,6,amber(),3);right_label(status,right,ny+(tight?3:8),14,amber());
  float64 tw=inner<318?inner/3:96;
  if(click&&contains_point(mouse,left,ty,tw*3,30)){
   int64 pick=static_cast<int64>((mouse.x-left)/tw);
   if(contains_point(mouse,left+pick*tw,ty,tw-3,30)&&(pick==0||(pick==1&&!run.steps.empty())||(pick==2&&!run.result.empty())))tab_index=pick;
  }
  tab_motion.target(static_cast<float64>(tab_index),frame_time,54000);
  float64 tab_x=left+tw*tab_motion.value(frame_time);
  fill(tab_x,ty,tw-3,29,raised(),4);fill(tab_x,ty+28,tw-3,2,amber(),1);
  for(int64 i=0;i<3;i+=1){
   std::string text=i==0?"Overview":(i==1?"Timeline":"Files");
   float64 tx=left+i*tw;bool enabled=i==0||(i==1&&!run.steps.empty())||(i==2&&!run.result.empty());
   center_text(text,tx,ty,tw-3,27,15,enabled?ink():muted(),title_face);
  }
  rule(left,ty+30,inner);
  if(tab_index!=painted_tab||selected!=painted_target){
   content_started=frame_time;painted_tab=tab_index;painted_target=selected;
  }
  float64 remain=frame_time-content_started>=210000?0:1-static_cast<float64>(frame_time-content_started)/210000;
  remain=remain*remain;
  layer_alpha=1-0.7*remain;body+=10*remain;
  float64 room=nav-body-8;
  if(tab_index==1)trace_view(run,left,body,inner,room,mouse,click);
  else if(tab_index==2)files_view(run,left,body,inner,room,mouse,click);
  else overview(left,body,inner,room,busy,run);
  layer_alpha=1;rule(left,nav-4,inner);
  if(run.started!=0){
   uint64 end=run.ended!=0?run.ended:static_cast<uint64>(mono_us());
   std::string footer="Elapsed   "+elapsed(end-run.started);
   if(tab_index==2&&tight&&!run.directory.empty())footer=run.directory;
   label(fit_label(footer,inner-125,14,regular_face),left,nav+8,14,muted(),regular_face);
  }
  bool result_action=tab_index==2&&!run.steps.empty();
  if(menu_button(result_action?"View timeline":(busy?"Working...":"Start Dump"),right-118,nav,118,mouse,click,target&&!busy,!result_action)){
   if(result_action)tab_index=1;
   else{
    run_number+=1;expanded_step=-1;trace_page=-1;file_page=0;tab_index=1;
    set_status("Queued",name);dump_requested.store(1);
   }
  }
 }
 float64 reveal=search_motion.value(frame_time);
 if(!busy&&(search_active||reveal>0.001)){
  layer_alpha=reveal;
  bool interactive=search_active&&modal;
  search_dialog(x,y,w,h,mouse,pressed&&interactive,enter&&interactive,up&&interactive,next&&interactive,narrow);
  layer_alpha=1;
 }
 sleep_us(16000);
}

void dump_callback(int64 data){
 if(loaded.load()==0)return;if(dump_requested.load()==0){sleep_us(10000);return;}
 if(selected<0||selected>=static_cast<int64>(processes.size())){set_status("Select process","Selection is no longer valid");dump_requested.store(0);return;}
 uint64 target=processes[selected].pid;std::string target_name=processes[selected].name;run_dump(target,target_name);dump_requested.store(0);
}
}

int64 main(){
 ue_sdk_dump::loaded.store(1);ue_sdk_dump::load_config();
 try{
  ue_sdk_dump::regular_face=ue_sdk_dump::menu_font("Nunito_400Regular.ttf","segoeui.ttf");
  ue_sdk_dump::title_face=ue_sdk_dump::menu_font("Nunito_600SemiBold.ttf","seguisb.ttf");
  ue_sdk_dump::enumerate_processes();
  ue_sdk_dump::ui_routine=register_routine(reinterpret_cast<int64>(ue_sdk_dump::draw_process_menu),0);
  ue_sdk_dump::dump_routine=register_routine(reinterpret_cast<int64>(ue_sdk_dump::dump_callback),0);
  if(ue_sdk_dump::ui_routine==-1||ue_sdk_dump::dump_routine==-1){
   if(ue_sdk_dump::ui_routine!=-1)unregister_routine(ue_sdk_dump::ui_routine);if(ue_sdk_dump::dump_routine!=-1)unregister_routine(ue_sdk_dump::dump_routine);
   ue_sdk_dump::loaded.store(0);println("[ue-dump] ROUTINE_REGISTER_FAILED");return 0;
  }
  println("[ue-dump] Loaded. Select a process in the on-screen list, then Start Dump.");return 1;
 }catch(...){ue_sdk_dump::loaded.store(0);println("[ue-dump] START_EXCEPTION");return 0;}
}
int64 unload(){
 ue_sdk_dump::loaded.store(0);ue_sdk_dump::dump_requested.store(0);
 for(uint64 i=0;i<500&&ue_sdk_dump::dump_running.load()!=0;i+=1)sleep_us(10000);
 if(ue_sdk_dump::ui_routine!=-1)unregister_routine(ue_sdk_dump::ui_routine);ue_sdk_dump::ui_routine=-1;
 if(ue_sdk_dump::dump_routine!=-1)unregister_routine(ue_sdk_dump::dump_routine);ue_sdk_dump::dump_routine=-1;
 ue_sdk_dump::release_icons();
 ue_sdk_dump::owner=proc_t();println("[ue-dump] Unloaded");return 0;
}

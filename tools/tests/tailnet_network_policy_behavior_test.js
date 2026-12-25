'use strict';
// Tailnet-specific userscript origin policy regression. Exercises the production
// UserScriptNetwork with a fake TailnetGateway; no sockets or real DNS are used.
const fs = require('fs'), path = require('path'), cp = require('child_process');
const args = process.argv.slice(2), option = (name, fallback) =>
  args.includes(name) ? args[args.indexOf(name) + 1] : fallback;
const project = path.resolve(__dirname, '../..');
const out = path.resolve(option('--out', path.join(require('os').tmpdir(), 'median-tailnet-policy-' + process.pid)));
const jdk = option('--jdk', process.env.JAVA_HOME || '');
fs.mkdirSync(out, { recursive: true });
const sources = [];
function save(name, content) {
  const file = path.join(out, name); fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content); sources.push(file);
}
save('android/content/Context.java', 'package android.content;public abstract class Context {}');
save('android/os/Handler.java', `package android.os;
public final class Handler {public final java.util.Queue<Runnable> tasks=new java.util.concurrent.ConcurrentLinkedQueue<>();public boolean post(Runnable r){tasks.add(r);return true;}public void drain(){Runnable r;while((r=tasks.poll())!=null)r.run();}}`);
save('android/webkit/ValueCallback.java', 'package android.webkit;public interface ValueCallback<T>{void onReceiveValue(T value);}');
save('android/webkit/WebView.java', `package android.webkit;
public final class WebView {public final java.util.List<String> scripts=new java.util.ArrayList<>();public void evaluateJavascript(String js,ValueCallback<String> c){scripts.add(js);}}`);
save('android/webkit/CookieManager.java', `package android.webkit;import java.util.*;
public final class CookieManager {private static final CookieManager INSTANCE=new CookieManager();private final Map<String,String> cookies=new HashMap<>();public static CookieManager getInstance(){return INSTANCE;}public String getCookie(String url){return cookies.get(url);}public void setCookie(String url,String value){cookies.put(url,value);}public void reset(){cookies.clear();}}`);
save('android/util/Base64.java', `package android.util;
public final class Base64 {public static final int DEFAULT=0,NO_WRAP=2;public static byte[] decode(String value,int flags){return java.util.Base64.getMimeDecoder().decode(value);}public static String encodeToString(byte[] value,int flags){return java.util.Base64.getEncoder().encodeToString(value);}}`);
// G-17: production UserScriptNetwork logs inside catch blocks behind BuildConfig.DEBUG.
save('android/util/Log.java', `package android.util;
public final class Log {public static int w(String t,String m){return 0;}public static int w(String t,String m,Throwable e){return 0;}public static int e(String t,String m){return 0;}public static int e(String t,String m,Throwable e){return 0;}public static int d(String t,String m){return 0;}public static int i(String t,String m){return 0;}}`);
save('com/xinyv/median/BuildConfig.java', `package com.xinyv.median;
public final class BuildConfig {public static final boolean DEBUG=true;}
`);
save('org/json/JSONObject.java', String.raw`package org.json;import java.util.*;
public class JSONObject {private final Map<String,Object> values=new LinkedHashMap<>();public JSONObject(){}public JSONObject put(String key,Object value){values.put(key,value);return this;}public boolean has(String key){return values.containsKey(key);}public boolean optBoolean(String key,boolean fallback){Object value=values.get(key);return value instanceof Boolean?(Boolean)value:fallback;}public double optDouble(String key,double fallback){try{Object value=values.get(key);return value==null?fallback:Double.parseDouble(value.toString());}catch(RuntimeException error){return fallback;}}public String optString(String key,String fallback){Object value=values.get(key);return value==null?fallback:value.toString();}
public int optInt(String key,int fallback){try{Object value=values.get(key);return value==null?fallback:Integer.parseInt(value.toString());}catch(RuntimeException error){return fallback;}}public JSONObject optJSONObject(String key){Object value=values.get(key);return value instanceof JSONObject?(JSONObject)value:null;}public Iterator<String> keys(){return values.keySet().iterator();}
public static String quote(String raw){if(raw==null)return "\"\"";StringBuilder out=new StringBuilder("\"");for(int i=0;i<raw.length();i++){char c=raw.charAt(i);switch(c){case '\"':out.append("\\\"");break;case '\\':out.append("\\\\");break;case '\r':out.append("\\r");break;case '\n':out.append("\\n");break;case '\t':out.append("\\t");break;default:if(c<32)out.append(String.format("\\u%04x",(int)c));else out.append(c);}}return out.append('\"').toString();}
static String encode(Object value){if(value==null)return "null";return value instanceof String?quote((String)value):value.toString();}public String toString(){StringBuilder out=new StringBuilder("{");boolean first=true;for(Map.Entry<String,Object> entry:values.entrySet()){if(!first)out.append(',');first=false;out.append(quote(entry.getKey())).append(':').append(encode(entry.getValue()));}return out.append('}').toString();}}
`);
save('org/json/JSONArray.java', String.raw`package org.json;
public class JSONArray {private final java.util.List<Object> values=new java.util.ArrayList<>();public JSONArray put(Object value){values.add(value);return this;}public String toString(){StringBuilder out=new StringBuilder("[");for(int i=0;i<values.size();i++){if(i>0)out.append(',');out.append(JSONObject.encode(values.get(i)));}return out.append(']').toString();}}
`);
save('com/xinyv/median/UserScriptStore.java', 'package com.xinyv.median;final class UserScriptStore {static String dispatchObjectName(String token,String script){return "__medianDispatch_"+script;}}');
save('com/xinyv/median/TailnetNetworkPolicyRegression.java', String.raw`package com.xinyv.median;
import android.content.Context;import android.os.Handler;import android.webkit.CookieManager;import android.webkit.WebView;
import com.xinyv.median.tailnet.TailnetGateway;import org.json.*;
import java.io.*;import java.net.*;import java.nio.charset.StandardCharsets;import java.nio.file.*;import java.security.Security;import java.util.*;import java.util.concurrent.*;
public final class TailnetNetworkPolicyRegression {
 private static final String TOKEN="0123456789abcdef0123456789abcdef",SCRIPT="tailnet-policy";
 private static final Map<String,Queue<Spec>> routes=new HashMap<>(); private static final List<FakeConnection> opened=new ArrayList<>();private static final List<Proxy> proxies=new ArrayList<>();

 static void check(boolean value,String message){if(!value)throw new AssertionError(message);}
 static boolean okay(String result){return result!=null&&result.contains("\"ok\":true");}
 static boolean event(Host host,String name){return host.events().contains(",\""+name+"\",");}
 static final class Spec {int status=200;String contentType="text/plain;charset=UTF-8";byte[] body="ok".getBytes(StandardCharsets.UTF_8);final Map<String,List<String>> headers=new LinkedHashMap<>();Spec redirect(int code,String location){status=code;return header("Location",location);}Spec header(String name,String value){headers.put(name,Arrays.asList(value));return this;}Map<String,List<String>> fields(){return headers;}}
 static final class FakeConnection extends HttpURLConnection {
  final Spec spec;final Map<String,String> requestHeaders=new TreeMap<>(String.CASE_INSENSITIVE_ORDER);int disconnects;
  FakeConnection(URL url,Spec spec){super(url);this.spec=spec;}
  public void connect(){connected=true;}public void disconnect(){disconnects++;}public boolean usingProxy(){return false;}
  public void setRequestMethod(String value){check(!connected,"method after connect");method=value;}
  public void setDoOutput(boolean value){check(!connected,"output after connect");super.setDoOutput(value);}
  public void setRequestProperty(String name,String value){check(!connected,"header after connect");requestHeaders.put(name,value);}
  public String getRequestProperty(String name){return requestHeaders.get(name);}
  public OutputStream getOutputStream(){return new ByteArrayOutputStream();}
  public int getResponseCode(){return spec.status;}public String getResponseMessage(){return "OK";}
  public String getContentType(){return spec.contentType;}public long getContentLengthLong(){return spec.body.length;}
  public Map<String,List<String>> getHeaderFields(){return spec.fields();}
  public String getHeaderField(String name){List<String> values=spec.headers.get(name);return values==null?null:values.get(0);}
  public InputStream getInputStream(){return new ByteArrayInputStream(spec.body);}
  public InputStream getErrorStream(){return getInputStream();}
 }
 static final class Host implements UserScriptNetwork.Host {
  final Queue<Runnable> tasks=new ArrayDeque<>();final Handler handler=new Handler();final WebView view=new WebView();final UserScriptNetwork network;final List<String> policies=new ArrayList<>();
  Host(TailnetGateway gateway){this.network=new UserScriptNetwork(handler,this,gateway);}
  public boolean executeNetworkTask(Runnable task){tasks.add(task);return true;}
  public boolean canConnect(String script,String url,String page){policies.add(url);return true;}
  public boolean isCurrentRequestDocument(WebView source,String token,String script,long generation){return source==view&&TOKEN.equals(token)&&SCRIPT.equals(script)&&generation==1L;}
  public void scheduleCookieFlush(){}
  boolean request(String target,String page){return okay(network.request(view,TOKEN,SCRIPT,new JSONObject().put("u",target).put("i","policy"),page,1L));}
  void run(){tasks.remove().run();handler.drain();}
  String events(){return String.join("\n",view.scripts);}
 }
 static final class Gateway implements TailnetGateway {
  final Set<String> internal=new HashSet<>();boolean connected=true,proxyReady=true,available=true,allTraffic;
  public void initialize(Context context){}public void attachWebView(WebView view){}
  public void setConnection(String hostname,String authKey,String controlUrl){}
  public boolean isAvailable(){return available;}public boolean isConnected(){return connected;}public boolean isStarting(){return false;}
  public String statusText(){return connected?"connected":"idle";}public String loginUrl(){return "";}
  public void start(){}public void stop(){}public void setAcceptSharedRoutes(boolean accept){}public void setExitNode(String stableId){}
  public String exitNodesJson(){return "[]";}public int proxyPort(){return proxyReady?43210:0;}public String proxyHost(){return proxyReady?"127.42.0.9":"";}
  public boolean shouldProxyHost(String host){return allTraffic||internal.contains(host);}
  public boolean isTailnetInternalHost(String host){return !host.equals("ts.net")&&!host.endsWith(".ts.net")&&internal.contains(host);}
  public void onBackground(){}public void onForeground(){}
  public String proxyModeSummary(){return "";}public String recentProxyLogs(){return "";}
  public String recentProxyLogsFull(){return "";}public String networkDiagnostics(){return "";}
 }
 static Spec route(String url){Spec spec=new Spec();Queue<Spec> queue=routes.computeIfAbsent(url,key->new ArrayDeque<>());queue.add(spec);return spec;}
 static void reset(){routes.clear();opened.clear();proxies.clear();CookieManager.getInstance().reset();}
 static JSONObject args(String target){return new JSONObject().put("u",target).put("i","policy");}
 static boolean lastProxyIs(String host,int port){return !proxies.isEmpty()&&proxies.get(proxies.size()-1)!=null&&proxies.get(proxies.size()-1).address() instanceof InetSocketAddress&&((InetSocketAddress)proxies.get(proxies.size()-1).address()).getHostString().equals(host)&&((InetSocketAddress)proxies.get(proxies.size()-1).address()).getPort()==port;}
 public static void main(String[] argv)throws Exception{
  Path hosts=Path.of(argv[0]);Files.writeString(hosts,"8.8.8.8 page.test internal.test nas.example.test\n8.8.4.4 public.test\n",StandardCharsets.UTF_8);
  Security.setProperty("networkaddress.cache.ttl","0");Security.setProperty("networkaddress.cache.negative.ttl","0");
  URL.setURLStreamHandlerFactory(protocol->{
   if(!"http".equals(protocol)&&!"https".equals(protocol))return null;
   return new URLStreamHandler(){
    protected URLConnection openConnection(URL url){return openConnection(url,null);}
    protected URLConnection openConnection(URL url,Proxy proxy){
     proxies.add(proxy);Queue<Spec> queue=routes.get(url.toString());check(queue!=null&&!queue.isEmpty(),"unexpected network attempt: "+url);
     Spec spec=queue.remove();FakeConnection connection=new FakeConnection(url,spec);opened.add(connection);return connection;
    }
   };
  });
  int cases=0;
  reset();Gateway publicDenied=new Gateway();publicDenied.internal.add("internal.test");Host denied=new Host(publicDenied);denied.request("https://internal.test/data","https://page.test/page");denied.run();check(opened.isEmpty()&&!event(denied,"load")&&denied.events().contains("local network target denied"),"public page cannot reach Tailnet internal target");cases++;
  reset();Gateway split=new Gateway();split.internal.add("nas.example.test");Host splitHost=new Host(split);splitHost.request("https://nas.example.test/data","https://page.test/page");splitHost.run();check(opened.isEmpty()&&splitHost.events().contains("local network target denied"),"split-DNS target with public system answer stays denied from public page");cases++;
  reset();Gateway internal=new Gateway();internal.internal.add("internal.test");route("https://internal.test/data");Host internalHost=new Host(internal);internalHost.request("https://internal.test/data","https://internal.test/page");internalHost.run();check(opened.size()==1&&event(internalHost,"load")&&lastProxyIs("127.42.0.9",43210),"internal page reaches internal target through tsnet proxy");cases++;
  reset();Gateway funnel=new Gateway();funnel.internal.add("node.ts.net");funnel.internal.add("internal.test");route("https://internal.test/data");Host funnelHost=new Host(funnel);funnelHost.request("https://internal.test/data","https://node.ts.net/page");funnelHost.run();check(opened.isEmpty()&&funnelHost.events().contains("local network target denied"),"*.ts.net page is not treated as internal");cases++;
  reset();Gateway offline=new Gateway();offline.connected=false;offline.internal.add("internal.test");route("https://internal.test/data");Host offlineHost=new Host(offline);offlineHost.request("https://internal.test/data","https://internal.test/page");offlineHost.run();check(opened.isEmpty()&&offlineHost.events().contains("local network target denied"),"disconnected gateway cannot grant internal page access");cases++;
  reset();Gateway notReady=new Gateway();notReady.proxyReady=false;notReady.internal.add("internal.test");Host notReadyHost=new Host(notReady);notReadyHost.request("https://internal.test/data","https://internal.test/page");notReadyHost.run();check(opened.isEmpty()&&notReadyHost.events().contains("代理未就绪"),"proxy-not-ready fails closed before opening connection");cases++;
  reset();Gateway redirectGateway=new Gateway();redirectGateway.internal.add("internal.test");route("https://public.test/start").redirect(302,"https://internal.test/data");Host redirectHost=new Host(redirectGateway);redirectHost.request("https://public.test/start","https://page.test/page");redirectHost.run();check(opened.size()==1&&redirectHost.events().contains("local network target denied"),"redirect to Tailnet target from public page is denied before second connect");cases++;
  reset();Gateway publicTarget=new Gateway();publicTarget.internal.add("internal.test");route("https://public.test/data");Host publicHost=new Host(publicTarget);publicHost.request("https://public.test/data","https://internal.test/page");publicHost.run();check(opened.size()==1&&event(publicHost,"load")&&!lastProxyIs("127.42.0.9",43210),"internal page still reaches public target without proxy");cases++;
  System.out.println("TailnetNetworkPolicyRegression passed: "+cases+" gateway policy cases; no network sockets");
 }
}
`);
function run(name, values) {
  const executable = jdk ? path.join(jdk, 'bin', name + (process.platform === 'win32' ? '.exe' : '')) : name;
  const result = cp.spawnSync(executable, values, { encoding: 'utf8', windowsHide: true });
  if (result.stdout) process.stdout.write(result.stdout); if (result.stderr) process.stderr.write(result.stderr);
  if (result.error || result.status !== 0) throw result.error || new Error(name + ' exit ' + result.status);
}
const production = name => path.join(project, 'app/src/main/java/com/xinyv/median', name + '.java');
run('javac', ['-encoding', 'UTF-8', '--release', '17', '-d', out, ...sources,
  production('UserScriptNetwork'), production('NetworkSecurity'), production('ErrorText'), production('UiText'),
  path.join(project, 'app/src/main/java/com/xinyv/median/tailnet/TailnetGateway.java')]);
const hostsFile = path.join(out, 'isolated-hosts.txt');
run('java', ['-Djdk.net.hosts.file=' + hostsFile, '-cp', out, 'com.xinyv.median.TailnetNetworkPolicyRegression', hostsFile]);

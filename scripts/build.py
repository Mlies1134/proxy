#!/usr/bin/env python3
# Generates both Shadowrocket INI and Clash-compatible YAML outputs.
import base64, json, os, re, urllib.request
from urllib.parse import urlsplit, parse_qs, unquote
import yaml

SOURCES = [
 ("zhuhai_nodes", "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt"),
 ("ermaozi_v2ray", "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt"),
 ("zhuhai_clash", "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml"),
]
TEST_URL = "http://www.gstatic.com/generate_204"

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0 proxy-builder"})
    with urllib.request.urlopen(req, timeout=35) as r:
        return r.read().decode("utf-8", "replace")

def b64decode(s):
    s = s.strip()
    for candidate in (s, s.replace("-", "+").replace("_", "/")):
        try:
            return base64.b64decode(candidate + "=" * (-len(candidate) % 4)).decode("utf-8", "replace")
        except Exception:
            pass
    return ""

def clean_name(s, fallback):
    s = unquote(str(s or fallback)).strip()
    s = re.sub(r"[\[\],\r\n]", " ", s)
    s = re.sub(r"\s+", " ", s)
    return s[:70] or fallback

def q1(q, key, default=""):
    return (q.get(key) or [default])[0]

def from_uri(line):
    line = line.strip()
    if not line or "://" not in line:
        return None
    scheme = line.split("://",1)[0].lower()
    if scheme == "vmess":
        obj = json.loads(b64decode(line.split("://",1)[1]))
        net = obj.get("net","tcp")
        p = {"name":clean_name(obj.get("ps"),"vmess"),"type":"vmess","server":obj.get("add"),"port":int(obj.get("port",0)),"username":obj.get("id"),"alterId":int(obj.get("aid",0) or 0),"cipher":obj.get("scy","auto")}
        if obj.get("tls") == "tls": p.update({"tls":True,"sni":obj.get("sni") or obj.get("host")})
        if net == "ws": p.update({"ws":True,"ws-path":obj.get("path","/"),"ws-headers":("Host:"+obj["host"]) if obj.get("host") else ""})
        elif net == "grpc": p.update({"grpc":True,"grpc-service-name":obj.get("path") or obj.get("serviceName","")})
        elif net == "tcp" and obj.get("type") == "http": p.update({"http-obfs":True})
        return p
    if scheme not in ("vless","trojan","ss","ssr","socks","socks5","http","https","hysteria","hysteria2","hy2","anytls"):
        return None
    u = urlsplit(line)
    q = parse_qs(u.query)
    name = clean_name(unquote(u.fragment), scheme)
    host, port = u.hostname, u.port
    if not host or not port: return None
    if scheme == "ss":
        raw = line[5:].split("#",1)[0]
        if "@" not in raw:
            decoded = b64decode(raw)
            if "@" not in decoded: return None
            raw = decoded
        left, right = raw.rsplit("@",1)
        if "://" in left: left = left.split("://",1)[1]
        if ":" not in left: return None
        method, password = left.split(":",1)
        return {"name":name,"type":"ss","server":host,"port":port,"cipher":unquote(method),"password":unquote(password)}
    if scheme in ("socks","socks5","http","https"):
        p={"name":name,"type":"socks5" if scheme in ("socks","socks5") else "http","server":host,"port":port}
        if u.username: p["username"]=unquote(u.username)
        if u.password: p["password"]=unquote(u.password)
        if scheme=="https": p["tls"]=True
        return p
    if scheme == "ssr": return None
    p={"name":name,"type":"hysteria2" if scheme=="hy2" else scheme,"server":host,"port":port}
    if scheme in ("vless","trojan"):
        if scheme=="vless": p["username"]=unquote(u.username or "")
        if scheme=="trojan": p["password"]=unquote(u.username or "")
        p["tls"]=True
        if q1(q,"sni"): p["sni"]=q1(q,"sni")
        elif q1(q,"peer"): p["sni"]=q1(q,"peer")
        if q1(q,"fp"): p["client-fingerprint"]=q1(q,"fp")
        if q1(q,"type")=="ws":
            p["ws"]=True; p["ws-path"]=q1(q,"path","/")
            if q1(q,"host"): p["ws-headers"]="Host:"+q1(q,"host")
        if q1(q,"type")=="grpc":
            p["grpc"]=True; p["grpc-service-name"]=q1(q,"serviceName") or q1(q,"service-name")
        if q1(q,"flow"): p["flow"]=q1(q,"flow")
        if q1(q,"pbk"): p["reality-public-key"]=q1(q,"pbk")
        if q1(q,"sid"): p["reality-short-id"]=q1(q,"sid")
        if q1(q,"security")=="reality": p["reality"]=True
        return p
    if scheme in ("hysteria","hysteria2","hy2"):
        p["tls"]=True
        for k, dest in (("sni","sni"),("alpn","alpn"),("obfs","obfs"),("obfs-password","obfs-password"),("upmbps","up"),("downmbps","down")):
            if q1(q,k): p[dest]=q1(q,k)
        if q1(q,"insecure")=="1": p["skip-cert-verify"]=True
        return p
    if scheme=="anytls":
        p["password"]=unquote(u.username or "")
        p["tls"]=True
        if q1(q,"sni"): p["sni"]=q1(q,"sni")
        if q1(q,"insecure")=="1": p["skip-cert-verify"]=True
        return p
    return None

def from_clash(x):
    t=str(x.get("type","")).lower()
    supported={"ss":"ss","socks5":"socks5","http":"http","https":"http","vmess":"vmess","vless":"vless","trojan":"trojan","hysteria":"hysteria","hysteria2":"hysteria2","anytls":"anytls"}
    if t not in supported: return None
    p={"name":clean_name(x.get("name"),t),"type":supported[t],"server":x.get("server"),"port":int(x.get("port",0))}
    for a,b in (("cipher","cipher"),("password","password"),("uuid","username"),("alterId","alterId"),("servername","sni"),("sni","sni"),("flow","flow"),("network","network"),("client-fingerprint","client-fingerprint"),("skip-cert-verify","skip-cert-verify"),("username","username"),("tls","tls"),("obfs","obfs"),("obfs-password","obfs-password"),("alpn","alpn"),("up","up"),("down","down")):
        if a in x and x[a] not in (None,""): p[b]=x[a]
    if x.get("type")=="vless":
        p["tls"]=bool(x.get("tls",True))
        ro=x.get("reality-opts") or {}
        if ro.get("public-key"): p["reality-public-key"]=ro["public-key"]
        if ro.get("short-id"): p["reality-short-id"]=ro["short-id"]
    if x.get("network")=="ws":
        p["ws"]=True
        wo=x.get("ws-opts") or {}
        p["ws-path"]=wo.get("path","/")
        headers=wo.get("headers") or {}
        if headers.get("Host"): p["ws-headers"]="Host:"+str(headers["Host"])
    if x.get("network")=="grpc":
        p["grpc"]=True
        p["grpc-service-name"]=(x.get("grpc-opts") or {}).get("grpc-service-name","")
    if x.get("tls") and x.get("servername"): p["tls"]=True
    if x.get("skip-cert-verify"): p["skip-cert-verify"]=True
    if t=="anytls": p["tls"]=True
    return p

def decode_nodes(text):
    # subscriptions may be plain URI lines or base64-wrapped URI lists
    if "://" not in text:
        decoded=b64decode(text)
        if decoded: text=decoded
    return [x.strip() for x in text.splitlines() if "://" in x]

def key(p):
    fields=("type","server","port","username","password","cipher","alterId","sni","flow","ws-path","ws-headers","grpc-service-name","reality-public-key","reality-short-id","obfs","obfs-password")
    return tuple(str(p.get(k,"")) for k in fields)

def qv(v):
    s=str(v)
    if any(c in s for c in ', "'):
        return '"'+s.replace("\\","\\\\").replace('"','\\"')+'"'
    return s

def emit(p):
    # Shadowrocket uses comma-separated protocol fields, not "type=host:port".
    t=p["type"]; server=str(p["server"]); port=str(p["port"])
    args=[]
    def valid(v):
        return v is not None and str(v).strip().lower() not in ("", "null", "none", "undefined")
    if t=="ss":
        if valid(p.get("cipher")): args.append("encrypt-method="+qv(p["cipher"]))
        if valid(p.get("password")): args.append("password="+qv(p["password"]))
    elif t=="vmess":
        if valid(p.get("username")): args.append("username="+qv(p["username"]))
        args.append("method="+qv(p.get("cipher") or "auto"))
        args.append("alter-id="+str(p.get("alterId",0)))
    elif t=="vless":
        if valid(p.get("username")): args.append("username="+qv(p["username"]))
        if valid(p.get("flow")): args.append("flow="+qv(p["flow"]))
    elif t in ("trojan","hysteria","hysteria2","anytls"):
        if valid(p.get("password")): args.append("password="+qv(p["password"]))
    elif t in ("socks5","http"):
        if valid(p.get("username")): args.append("username="+qv(p["username"]))
        if valid(p.get("password")): args.append("password="+qv(p["password"]))
    if p.get("tls"): args.append("tls=true")
    if p.get("sni"): args.append("tls-host="+qv(p["sni"]))
    if p.get("skip-cert-verify"): args.append("tls-verification=false")
    if p.get("client-fingerprint"): args.append("tls-fingerprint="+qv(p["client-fingerprint"]))
    if p.get("ws"): 
        args.append("ws=true")
        if p.get("ws-path"): args.append("ws-path="+qv(p["ws-path"]))
        if p.get("ws-headers"): args.append("ws-headers="+qv(p["ws-headers"]))
    if p.get("grpc"):
        args.append("grpc=true")
        if p.get("grpc-service-name"): args.append("grpc-service-name="+qv(p["grpc-service-name"]))
    if p.get("reality-public-key"):
        args.append("reality=true")
        args.append("public-key="+qv(p["reality-public-key"]))
        if p.get("reality-short-id"): args.append("short-id="+qv(p["reality-short-id"]))
    if p.get("obfs"): args.append("obfs="+qv(p["obfs"]))
    if p.get("obfs-password"): args.append("obfs-password="+qv(p["obfs-password"]))
    if p.get("alpn"): args.append("alpn="+qv(p["alpn"]))
    if p.get("up"): args.append("up="+qv(p["up"]))
    if p.get("down"): args.append("down="+qv(p["down"]))
    if t in ("ss","vmess","vless","trojan","hysteria","hysteria2","anytls","socks5"):
        args.append("udp-relay=true")
    return clean_name(p["name"],t)+" = "+t+", "+server+", "+port+(", "+", ".join(args) if args else "")


def to_clash(p):
    t=p["type"]
    if t not in ("ss","vmess","vless","trojan","socks5","http","hysteria","hysteria2","anytls"):
        return None
    x={"name":p["name"],"type":t,"server":p["server"],"port":int(p["port"])}
    for src,dst in (("cipher","cipher"),("password","password"),("username","uuid"),("alterId","alter-id"),("sni","servername"),("flow","flow"),("client-fingerprint","client-fingerprint"),("skip-cert-verify","skip-cert-verify"),("obfs","obfs"),("obfs-password","obfs-password"),("alpn","alpn"),("up","up"),("down","down")):
        v=p.get(src)
        if v is not None and str(v).strip().lower() not in ("","null","none","undefined"):
            x[dst]=v
    if t=="vmess":
        x["uuid"]=p.get("username","")
        x["alter-id"]=int(p.get("alterId",0) or 0)
        x["cipher"]=p.get("cipher") or "auto"
        if p.get("tls"): x["tls"]=True
    if t=="vless":
        x["uuid"]=p.get("username","")
        if p.get("tls"): x["tls"]=True
        if p.get("reality-public-key"):
            x["tls"]=True
            x["reality-opts"]={"public-key":p["reality-public-key"],"short-id":p.get("reality-short-id","")}
    if t=="ss":
        x["cipher"]=p.get("cipher","")
    if t in ("http","socks5") and p.get("username"):
        x["username"]=p["username"]
    if p.get("ws"):
        x["network"]="ws"
        x["ws-opts"]={"path":p.get("ws-path","/"),"headers":{}}
        h=p.get("ws-headers","")
        if h.lower().startswith("host:"): x["ws-opts"]["headers"]["Host"]=h[5:]
    if p.get("grpc"):
        x["network"]="grpc"
        x["grpc-opts"]={"grpc-service-name":p.get("grpc-service-name","")}
    return x

def build_clash_yaml(nodes, status):
    names=[p["name"] for p in nodes]
    proxies=[x for p in nodes if (x:=to_clash(p))]
    proxy_groups=[
        {"name":"🚀 节点选择","type":"select","proxies":["♻️ 自动选择","🔯 故障转移","DIRECT"]+names},
        {"name":"♻️ 自动选择","type":"url-test","proxies":names,"url":"http://www.gstatic.com/generate_204","interval":600,"tolerance":100},
        {"name":"🔯 故障转移","type":"fallback","proxies":names,"url":"http://www.gstatic.com/generate_204","interval":600},
        {"name":"🌍 国外流量","type":"select","proxies":["🚀 节点选择","♻️ 自动选择","🔯 故障转移","DIRECT"]}
    ]
    rules=[
        "DOMAIN-SUFFIX,baidu.com,DIRECT","DOMAIN-SUFFIX,qq.com,DIRECT","DOMAIN-SUFFIX,weixin.qq.com,DIRECT",
        "DOMAIN-SUFFIX,google.com,🌍 国外流量","DOMAIN-SUFFIX,youtube.com,🌍 国外流量",
        "DOMAIN-SUFFIX,googlevideo.com,🌍 国外流量","DOMAIN-SUFFIX,ytimg.com,🌍 国外流量",
        "DOMAIN-SUFFIX,tiktok.com,🌍 国外流量","DOMAIN-SUFFIX,tiktokv.com,🌍 国外流量",
        "DOMAIN-SUFFIX,tiktokcdn.com,🌍 国外流量","DOMAIN-SUFFIX,byteoversea.com,🌍 国外流量",
        "DOMAIN-SUFFIX,ibytedtos.com,🌍 国外流量","DOMAIN-SUFFIX,ipstatp.com,🌍 国外流量",
        "DOMAIN-SUFFIX,musical.ly,🌍 国外流量","DOMAIN-SUFFIX,doubleclick.net,REJECT",
        "DOMAIN-SUFFIX,googlesyndication.com,REJECT","DOMAIN-SUFFIX,google-analytics.com,REJECT",
        "DOMAIN-SUFFIX,appsflyer.com,REJECT","DOMAIN-SUFFIX,adjust.com,REJECT",
        "DOMAIN-SUFFIX,umeng.com,REJECT","DOMAIN-SUFFIX,cnzz.com,REJECT",
        "GEOIP,CN,DIRECT","MATCH,🌍 国外流量"
    ]
    doc={"mixed-port":7890,"allow-lan":False,"mode":"rule","log-level":"warning","ipv6":False,
         "dns":{"enable":True,"listen":"127.0.0.1:1053","enhanced-mode":"fake-ip",
                "nameserver":["https://1.1.1.1/dns-query","https://8.8.8.8/dns-query"],
                "fallback":["https://8.8.8.8/dns-query"]},
         "proxies":proxies,"proxy-groups":proxy_groups,"rules":rules}
    doc["# build-status"]="; ".join(status)+f"; unique supported nodes: {len(proxies)}"
    return yaml.safe_dump(doc,allow_unicode=True,sort_keys=False,default_flow_style=False)

def main():
    all_nodes=[]; status=[]
    for label,url in SOURCES:
        try:
            raw=fetch(url)
            nodes=[]
            if label=="zhuhai_clash":
                data=yaml.safe_load(raw) or {}
                nodes=[p for x in (data.get("proxies") or []) if (p:=from_clash(x))]
            else:
                for line in decode_nodes(raw):
                    try:
                        p=from_uri(line)
                        if p and p.get("server") and p.get("port"): nodes.append(p)
                    except Exception: pass
            if nodes:
                all_nodes.extend(nodes); status.append(f"{label}: {len(nodes)} parsed")
            else:
                status.append(f"{label}: no supported nodes")
        except Exception as e:
            status.append(f"{label}: fetch/parse failed ({type(e).__name__})")
    unique={}
    for p in all_nodes:
        if str(p.get("server","")).lower()=="brd.superproxy.io":
            continue
        k=key(p)
        if k not in unique: unique[k]=p
    nodes=list(unique.values())
    if not nodes: raise SystemExit("No valid nodes; refusing to overwrite published config.")
    # Stable, unique names
    used=set()
    for p in nodes:
        base=clean_name(p.get("name"),p["type"])
        name=base; i=2
        while name in used:
            name=f"{base} {i}"; i+=1
        p["name"]=name; used.add(name)
    names=[p["name"] for p in nodes]
    proxies="\n".join(emit(p) for p in nodes)
    groups=",".join(names)
    config=f"""# Shadowrocket subscription generated automatically. Free public nodes: use at your own risk.
[General]
ipv6 = false
dns-server = https://1.1.1.1/dns-query,https://8.8.8.8/dns-query
fallback-dns-server = system
udp-policy-not-supported-behaviour = REJECT
skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local, captive.apple.com
tun-excluded-routes = 239.255.255.250/32,224.0.0.251/32,ff02::fb/128

[Proxy]
{proxies}

[Proxy Group]
🚀 节点选择 = select,♻️ 自动选择,🔯 故障转移,🔮 负载均衡,DIRECT,{groups}
♻️ 自动选择 = url-test,{groups},url=http://www.gstatic.com/generate_204,interval=600,tolerance=100,timeout=5
🔯 故障转移 = fallback,{groups},url=http://www.gstatic.com/generate_204,interval=600,timeout=5
🔮 负载均衡 = load-balance,{groups},strategy=round-robin,url=http://www.gstatic.com/generate_204,interval=600,timeout=5
🌍 国外流量 = select,🚀 节点选择,♻️ 自动选择,🔯 故障转移,🔮 负载均衡,DIRECT

[Rule]
DOMAIN-SUFFIX,baidu.com,DIRECT
DOMAIN-SUFFIX,qq.com,DIRECT
DOMAIN-SUFFIX,weixin.qq.com,DIRECT
DOMAIN-SUFFIX,google.com,🌍 国外流量
DOMAIN-SUFFIX,youtube.com,🌍 国外流量
DOMAIN-SUFFIX,googlevideo.com,🌍 国外流量
DOMAIN-SUFFIX,ytimg.com,🌍 国外流量
DOMAIN-SUFFIX,tiktok.com,🌍 国外流量
DOMAIN-SUFFIX,tiktokv.com,🌍 国外流量
DOMAIN-SUFFIX,tiktokcdn.com,🌍 国外流量
DOMAIN-SUFFIX,byteoversea.com,🌍 国外流量
DOMAIN-SUFFIX,ibytedtos.com,🌍 国外流量
DOMAIN-SUFFIX,ipstatp.com,🌍 国外流量
DOMAIN-SUFFIX,musical.ly,🌍 国外流量
DOMAIN-SUFFIX,gecko31-normal-alisg.tiktokv.com,🌍 国外流量
DOMAIN-SUFFIX,doubleclick.net,REJECT
DOMAIN-SUFFIX,googlesyndication.com,REJECT
DOMAIN-SUFFIX,google-analytics.com,REJECT
DOMAIN-SUFFIX,appsflyer.com,REJECT
DOMAIN-SUFFIX,adjust.com,REJECT
DOMAIN-SUFFIX,umeng.com,REJECT
DOMAIN-SUFFIX,cnzz.com,REJECT
GEOIP,CN,DIRECT
FINAL,🌍 国外流量

# Build status:
# { " | ".join(status) }
# Unique supported nodes: {len(nodes)}
"""
    os.makedirs("dist",exist_ok=True)
    with open("dist/shadowrocket.conf","w",encoding="utf-8") as f: f.write(config)
    with open("dist/shadowrocket.yaml","w",encoding="utf-8") as f: f.write(build_clash_yaml(nodes,status))
    print("Sources: "+"; ".join(status))
    print(f"Unique nodes: {len(nodes)}")

if __name__=="__main__": main()

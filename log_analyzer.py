#!/usr/bin/env python3
"""
Log Analyzer (SSH + Apache) with CIDR blacklist cross-reference & exports
"""

import argparse, os, re
from datetime import datetime
import pandas as pd
import matplotlib.pyplot as plt
import ipaddress

# --- Helpers ---
MONTHS = {m: i for i, m in enumerate(
    ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], 1)}
IP_RX = r'((?:\d{1,3}\.){3}\d{1,3}|(?:[0-9A-Fa-f:]+))'

def ensure_outdir(d): os.makedirs(d, exist_ok=True); return d

# --- SSH Logs ---
def parse_ssh_logs(path):
    pattern = re.compile(
        r'(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+)\s+(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+(?P<message>.*)'
    )
    rows=[]
    if not os.path.isfile(path): return pd.DataFrame()
    with open(path,'r',encoding='utf-8',errors='ignore') as f:
        for line in f:
            m=pattern.search(line)
            if not m: continue
            g=m.groupdict()
            try:
                year=datetime.now().year
                mon=MONTHS.get(g['month'],1)
                day=int(g['day'])
                ts=datetime.strptime(f"{year}-{mon:02d}-{day:02d} {g['time']}", "%Y-%m-%d %H:%M:%S")
            except: ts=None
            rows.append({'time':ts,'host':g['host'],'message':g['message'].strip()})
    return pd.DataFrame(rows)

def extract_ip_from_msg(msg):
    if not isinstance(msg,str): return None
    m=re.search(r'from\s+(' + IP_RX + r')', msg)
    if m: return m.group(1)
    m=re.search(IP_RX, msg)
    return m.group(1) if m else None

def detect_ssh_bruteforce(df, threshold=3):
    if df.empty: return pd.Series(dtype=int)
    mask=df['message'].str.contains(r'Failed password|Invalid user',na=False)
    attacks=df[mask].copy()
    if attacks.empty: return pd.Series(dtype=int)
    attacks['ip']=attacks['message'].apply(extract_ip_from_msg)
    counts=attacks['ip'].value_counts()
    counts=counts[counts.index.notnull()]
    return counts[counts>threshold]

# --- Apache Logs ---
APACHE_RE=re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<req>[^"]+)"\s+(?P<status>\d{3})\s+(?P<size>\S+).*'
)

def parse_apache_logs(path):
    rows=[]
    if not os.path.isfile(path): return pd.DataFrame()
    with open(path,'r',encoding='utf-8',errors='ignore') as f:
        for line in f:
            m=APACHE_RE.match(line.strip())
            if not m: continue
            g=m.groupdict()
            method,path_part=None,None
            parts=g['req'].split()
            if len(parts)>=1: method=parts[0]
            if len(parts)>=2: path_part=parts[1]
            ts=pd.to_datetime(g['time'].split()[0], format="%d/%b/%Y:%H:%M:%S", errors='coerce')
            rows.append({'time':ts,'ip':g['ip'],'method':method,'path':path_part,
                         'status':int(g['status']) if g['status'].isdigit() else None})
    return pd.DataFrame(rows)

def detect_apache_dos(df, rpm_threshold=200, window_mins=1):
    alerts=[]
    if df.empty or 'time' not in df.columns: return pd.DataFrame()
    df2=df.dropna(subset=['ip','time']).set_index('time')
    for ip,grp in df2.groupby('ip'):
        counts=grp['ip'].resample(f"{window_mins}min").count()
        for ts,ct in counts.items():
            if ct>=rpm_threshold:
                alerts.append({'ip':ip,'count':int(ct),'type':'apache_DoS','time_start':ts})
    return pd.DataFrame(alerts)

def detect_apache_scanning(df, err_threshold=20):
    alerts=[]
    if df.empty: return pd.DataFrame()
    errs=df[df['status']==404]
    for ip,count in errs['ip'].value_counts().items():
        if count>=err_threshold:
            alerts.append({'ip':ip,'count':int(count),'type':'apache_scanning'})
    return pd.DataFrame(alerts)

# --- Blacklist (with CIDR support) ---
def load_blacklist(path):
    networks, ips = [], set()
    if not path or not os.path.isfile(path):
        return networks, ips
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        for ln in f:
            ln = ln.split('#',1)[0].strip()
            if not ln: continue
            try:
                if '/' in ln:
                    networks.append(ipaddress.ip_network(ln, strict=False))
                else:
                    ips.add(str(ipaddress.ip_address(ln)))
            except ValueError:
                continue
    return networks, ips

def ip_in_blacklist(ip_str, networks, ips):
    if not ip_str: return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if str(ip_obj) in ips: return True
    for net in networks:
        if ip_obj in net: return True
    return False

# --- Exports & Charts ---
def export_alerts(df,outdir):
    if df.empty: return
    df.to_csv(os.path.join(outdir,'alerts.csv'),index=False)
    df.to_json(os.path.join(outdir,'alerts.json'),orient='records')
    print("[OK] Alerts exported.")

def plot_top_ips(ser,outdir,title,fname):
    if ser.empty: return
    plt.figure(figsize=(8,4)); ser.plot(kind='bar'); plt.title(title)
    plt.tight_layout(); plt.savefig(os.path.join(outdir,fname)); plt.close()

# --- Main ---
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--ssh',default='auth.log')
    ap.add_argument('--apache',default='access.log')
    ap.add_argument('--out',default='./reports')
    ap.add_argument('--blacklist',default='blacklist.txt')
    ap.add_argument('--ssh-threshold',type=int,default=3)
    args=ap.parse_args()

    outdir=ensure_outdir(args.out)
    networks, ips = load_blacklist(args.blacklist)

    # SSH
    print("[*] SSH Analysis...")
    ssh_df=parse_ssh_logs(args.ssh)
    flagged=detect_ssh_bruteforce(ssh_df,args.ssh_threshold)
    if not flagged.empty: print(flagged)
    else: print("No suspicious SSH activity")

    # Apache
    print("[*] Apache Analysis...")
    apache_df=parse_apache_logs(args.apache)
    dos=detect_apache_dos(apache_df)
    scan=detect_apache_scanning(apache_df)

    if not dos.empty: print("DoS detected:\n",dos)
    if not scan.empty: print("Scanning detected:\n",scan)
    if dos.empty and scan.empty: print("No Apache issues found")

    # Alerts summary
    alerts=[]
    if not flagged.empty:
        for ip,c in flagged.items():
            alerts.append({'source':'ssh','ip':ip,'count':int(c),'type':'ssh_bruteforce'})
    for df in [dos,scan]:
        if not df.empty: alerts.extend(df.to_dict('records'))

    df_alerts=pd.DataFrame(alerts)
    if not df_alerts.empty:
        df_alerts['blacklisted'] = df_alerts['ip'].apply(lambda ip: ip_in_blacklist(ip, networks, ips))
        print("\n=== Alerts Summary ===")
        print(df_alerts)
        export_alerts(df_alerts,outdir)
        # charts
        plot_top_ips(flagged,outdir,"Top SSH Attackers","ssh_top_ips.png")
        if not apache_df.empty: 
            plot_top_ips(apache_df['ip'].value_counts(),outdir,"Top Apache Clients","apache_top_ips.png")

if __name__=="__main__": main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Scanner Profissional de Redes - Modo Híbrido (Scapy + Nmap)
Fase 1: Scan rápido com Scapy (encontra portas abertas)
Fase 2: Scan detalhado com Nmap (enumeração completa)

Autor: Iskender Chanazaroff
Versão: 2.0.0
Licença: MIT
"""

import random
import time
import sys
import argparse
import json
import csv
import subprocess
import os
import signal
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from ipaddress import ip_network, ip_address

# Bibliotecas opcionais com fallback
try:
    from tqdm import tqdm
    TQDM_AVAILABLE = True
except ImportError:
    TQDM_AVAILABLE = False
    print("⚠️  Instale 'tqdm' para barra de progresso: pip install tqdm")

try:
    import xml.etree.ElementTree as ET
    XML_AVAILABLE = True
except ImportError:
    XML_AVAILABLE = False

# Import Scapy
from scapy.all import IP, TCP, sr1, send, conf

# Cores para terminal (usando dicionário)
CORES = {
    'GREEN': '\033[92m',
    'YELLOW': '\033[93m',
    'RED': '\033[91m',
    'CYAN': '\033[96m',
    'RESET': '\033[0m',
    'BOLD': '\033[1m'
}

# Desativa verbosidade do Scapy
conf.verb = 0

# Controle de interrupção
interrupted = False

def signal_handler(sig, frame):
    """Handler para Ctrl+C"""
    global interrupted
    print(f"\n{CORES['RED']}⛔ Interrompido pelo usuário. Salvando checkpoint...{CORES['RESET']}")
    interrupted = True

signal.signal(signal.SIGINT, signal_handler)

def check_root():
    """Verifica se está rodando como root (necessário para SYN scan)"""
    if os.geteuid() != 0:
        print(f"{CORES['YELLOW']}⚠️  AVISO: SYN scan precisa de privilégios root!{CORES['RESET']}")
        print("   Execute com: sudo python3 scanner.py ...")
        resposta = input("   Continuar mesmo assim? (s/N): ")
        if resposta.lower() != 's':
            print(f"{CORES['RED']}❌ Scan cancelado.{CORES['RESET']}")
            sys.exit(1)
        return False
    return True

def save_checkpoint(data, filename="checkpoint.json"):
    """Salva resultados parciais para não perder se o scan for interrompido"""
    try:
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2, default=str)
        print(f"{CORES['GREEN']}💾 Checkpoint salvo: {filename}{CORES['RESET']}")
    except Exception as e:
        print(f"{CORES['RED']}⚠️ Erro ao salvar checkpoint: {e}{CORES['RESET']}")

def load_checkpoint(filename="checkpoint.json"):
    """Carrega checkpoint se existir"""
    if os.path.exists(filename):
        try:
            with open(filename, 'r') as f:
                return json.load(f)
        except:
            pass
    return None

class FastPortScanner:
    """
    Scanner rápido com Scapy (Phase 1)
    """
    def __init__(self, timeout=0.5, delay=0.01, max_workers=500, verbose=False):
        self.timeout = timeout
        self.delay = delay
        self.max_workers = max_workers
        self.verbose = verbose
        self.open_ports = {}  # {ip: [portas_abertas]}
        
    def scan_tcp_port(self, target, port):
        """Scan TCP SYN rápido"""
        sport = random.randint(1024, 65535)
        packet = IP(dst=target) / TCP(sport=sport, dport=port, flags="S")
        
        try:
            response = sr1(packet, timeout=self.timeout, verbose=0)
            
            if response and response.haslayer(TCP):
                if response[TCP].flags == 0x12:  # SYN-ACK
                    # Envia RST
                    send(IP(dst=target) / TCP(sport=sport, dport=port, flags="R"), verbose=0)
                    return True
            return False
        except:
            return False
    
    def scan_host(self, target, ports, pbar=None):
        """Escaneia um host específico"""
        open_ports = []
        
        # Scan com thread pool
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.scan_tcp_port, target, port): port for port in ports}
            
            for future in as_completed(futures):
                if interrupted:
                    break
                    
                port = futures[future]
                if future.result():
                    open_ports.append(port)
                    if self.verbose:
                        print(f"  {CORES['GREEN']}✅{CORES['RESET']} {target}:{port} aberta")
                
                # Pequeno delay
                time.sleep(self.delay)
                
                if pbar:
                    pbar.update(1)
        
        return open_ports
    
    def scan_network(self, targets, ports):
        """Escaneia toda a rede"""
        print(f"\n{CORES['BOLD']}{'='*70}{CORES['RESET']}")
        print(f"{CORES['BOLD']}FASE 1 - SCAN RÁPIDO COM SCAPY{CORES['RESET']}")
        print(f"{CORES['BOLD']}{'='*70}{CORES['RESET']}")
        print(f"Alvos: {len(targets)} hosts")
        print(f"Portas: {len(ports)} (top portas)")
        print(f"Timeout: {self.timeout}s | Delay: {self.delay}s | Threads: {self.max_workers}")
        print(f"{CORES['BOLD']}{'='*70}{CORES['RESET']}\n")
        
        # Verifica checkpoint
        checkpoint = load_checkpoint()
        if checkpoint:
            print(f"{CORES['YELLOW']}📦 Checkpoint encontrado! Retomando scan...{CORES['RESET']}")
            self.open_ports = checkpoint
        
        start_time = time.time()
        hosts_scanned = 0
        hosts_with_ports = len(self.open_ports)
        
        # Configura barra de progresso
        total_scans = len(targets) * len(ports)
        if TQDM_AVAILABLE:
            pbar = tqdm(total=total_scans, desc="Scan rápido", unit="portas")
        else:
            pbar = None
            print(f"Escaneando {len(targets)} hosts...")
        
        for target in targets:
            if interrupted:
                break
                
            # Pula se já está no checkpoint
            if target in self.open_ports:
                hosts_scanned += 1
                if pbar:
                    pbar.update(len(ports))
                continue
                
            hosts_scanned += 1
            if not TQDM_AVAILABLE:
                print(f"\n[{hosts_scanned}/{len(targets)}] Escaneando {target}...")
            
            open_ports = self.scan_host(target, ports, pbar)
            if open_ports:
                self.open_ports[target] = open_ports
                hosts_with_ports += 1
            
            # Salva checkpoint a cada 5 hosts
            if hosts_scanned % 5 == 0:
                save_checkpoint(self.open_ports)
        
        if pbar:
            pbar.close()
        
        elapsed = time.time() - start_time
        print(f"\n{CORES['BOLD']}{'='*70}{CORES['RESET']}")
        print(f"FASE 1 CONCLUÍDA em {elapsed:.2f} segundos")
        print(f"Hosts com portas abertas: {len(self.open_ports)}")
        
        return self.open_ports

class NmapScanner:
    """
    Scanner detalhado com Nmap (Phase 2)
    """
    def __init__(self, verbose=False):
        self.verbose = verbose
        self.results = {}
        
    def parse_nmap_output(self, xml_output):
        """Parse XML do Nmap de forma estruturada"""
        if not XML_AVAILABLE:
            return None
            
        try:
            results = []
            root = ET.fromstring(xml_output)
            
            for host in root.findall('host'):
                # Pega IP
                addr_elem = host.find('address')
                if addr_elem is None:
                    continue
                ip = addr_elem.get('addr', 'unknown')
                
                # Pega portas
                ports_elem = host.find('ports')
                if ports_elem is None:
                    continue
                
                for port in ports_elem.findall('port'):
                    state = port.find('state')
                    if state is not None and state.get('state') == 'open':
                        service = port.find('service')
                        results.append({
                            'ip': ip,
                            'port': port.get('portid'),
                            'protocol': port.get('protocol'),
                            'service': service.get('name') if service is not None else 'unknown',
                            'version': service.get('version') if service is not None else '',
                            'product': service.get('product') if service is not None else '',
                            'os': service.get('ostype') if service is not None else ''
                        })
            return results
        except Exception as e:
            if self.verbose:
                print(f"  ⚠️ Erro no parse XML: {e}")
            return None
    
    def scan_host(self, target, ports):
        """Executa Nmap em um host específico"""
        port_list = ','.join(map(str, ports))
        
        print(f"\n{CORES['CYAN']}[+] Executando Nmap em {target} (portas: {port_list}){CORES['RESET']}")
        
        # Comando Nmap otimizado
        cmd = [
            'nmap',
            '-sS',  # SYN scan
            '-sV',  # Version detection
            '-sC',  # Default scripts
            '-O',   # OS detection
            '-T4',  # Timing template (aggressive)
            '-p', port_list,
            '--open',
            '-oX', '-',  # XML output
            target
        ]
        
        try:
            # Executa Nmap
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 minutos max por host
            )
            
            # Parse XML
            parsed = self.parse_nmap_output(result.stdout)
            
            return {
                'stdout': result.stdout,
                'parsed': parsed,
                'command': ' '.join(cmd[:-2])  # Remove -oX do comando mostrado
            }
            
        except subprocess.TimeoutExpired:
            print(f"  {CORES['RED']}⚠️ Timeout no scan Nmap para {target}{CORES['RESET']}")
            return None
        except Exception as e:
            print(f"  {CORES['RED']}⚠️ Erro no Nmap: {e}{CORES['RESET']}")
            return None
    
    def scan_all(self, open_ports):
        """Escaneia todos os hosts com portas abertas"""
        if not open_ports:
            print(f"\n{CORES['RED']}[!] Nenhuma porta aberta encontrada na Fase 1.{CORES['RESET']}")
            return
        
        print(f"\n{CORES['BOLD']}{'='*70}{CORES['RESET']}")
        print(f"{CORES['BOLD']}FASE 2 - SCAN DETALHADO COM NMAP{CORES['RESET']}")
        print(f"{CORES['BOLD']}{'='*70}{CORES['RESET']}")
        print(f"Hosts para análise: {len(open_ports)}")
        print(f"{CORES['BOLD']}{'='*70}{CORES['RESET']}\n")
        
        start_time = time.time()
        hosts_scanned = 0
        
        for target, ports in open_ports.items():
            if interrupted:
                break
                
            hosts_scanned += 1
            print(f"\n{CORES['BOLD']}--- Scan detalhado {hosts_scanned}/{len(open_ports)}: {target} ---{CORES['RESET']}")
            
            result = self.scan_host(target, ports)
            if result:
                self.results[target] = result
                
                # Mostra resumo
                if result['parsed']:
                    print(f"\n{CORES['GREEN']}📌 PORTAS ENCONTRADAS:{CORES['RESET']}")
                    for svc in result['parsed']:
                        version = f" {svc['product']} {svc['version']}".strip()
                        print(f"  {CORES['GREEN']}✅{CORES['RESET']} {svc['port']}/{svc['protocol']} - {svc['service']}{version}")
                else:
                    # Fallback para output bruto
                    print(f"\n{CORES['YELLOW']}📌 RESULTADO BRUTO:{CORES['RESET']}")
                    for line in result['stdout'].split('\n'):
                        if '/tcp' in line and 'open' in line:
                            print(f"  {line.strip()}")
        
        elapsed = time.time() - start_time
        print(f"\n{CORES['BOLD']}{'='*70}{CORES['RESET']}")
        print(f"FASE 2 CONCLUÍDA em {elapsed:.2f} segundos")
        
        return self.results

class ReportGenerator:
    """
    Gera relatórios profissionais
    """
    def __init__(self, scapy_results, nmap_results, scan_info):
        self.scapy_results = scapy_results
        self.nmap_results = nmap_results
        self.scan_info = scan_info
    
    def save_json(self, filename):
        """Salva em JSON"""
        output = {
            'scan_info': self.scan_info,
            'summary': {
                'total_hosts_scanned': self.scan_info['total_hosts'],
                'hosts_with_open_ports': len(self.scapy_results),
                'total_open_ports': sum(len(ports) for ports in self.scapy_results.values())
            },
            'fast_scan_results': self.scapy_results,
            'detailed_scan_results': {}
        }
        
        # Formata resultados do Nmap de forma estruturada
        for target, data in self.nmap_results.items():
            if data and data.get('parsed'):
                output['detailed_scan_results'][target] = data['parsed']
            else:
                output['detailed_scan_results'][target] = data.get('stdout', '')
        
        with open(filename, 'w') as f:
            json.dump(output, f, indent=2, default=str)
        
        print(f"\n{CORES['GREEN']}[+] Relatório JSON salvo: {filename}{CORES['RESET']}")
    
    def save_csv(self, filename):
        """Salva em CSV com dados estruturados"""
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['IP', 'Porta', 'Protocolo', 'Serviço', 'Versão', 'Produto', 'OS'])
            
            for target, data in self.nmap_results.items():
                if data and data.get('parsed'):
                    for svc in data['parsed']:
                        writer.writerow([
                            svc['ip'],
                            svc['port'],
                            svc['protocol'],
                            svc['service'],
                            svc['version'],
                            svc['product'],
                            svc['os']
                        ])
                else:
                    # Fallback para output bruto
                    if data and data.get('stdout'):
                        for line in data['stdout'].split('\n'):
                            if '/tcp' in line and 'open' in line:
                                writer.writerow([target, line, '', '', '', '', ''])
        
        print(f"\n{CORES['GREEN']}[+] Relatório CSV salvo: {filename}{CORES['RESET']}")
    
    def save_txt(self, filename):
        """Salva em TXT formatado"""
        with open(filename, 'w') as f:
            f.write("="*80 + "\n")
            f.write("RELATÓRIO DE SCAN DE REDE\n")
            f.write(f"Data: {self.scan_info['datetime']}\n")
            f.write(f"Comando: {self.scan_info['command']}\n")
            f.write(f"Alvo: {self.scan_info['target']}\n")
            f.write(f"Duração total: {self.scan_info['total_time']:.2f}s\n")
            f.write("="*80 + "\n\n")
            
            # Sumário
            f.write("📊 SUMÁRIO\n")
            f.write("-"*40 + "\n")
            f.write(f"Hosts escaneados: {self.scan_info['total_hosts']}\n")
            f.write(f"Hosts com portas: {len(self.scapy_results)}\n")
            f.write(f"Total de portas: {sum(len(p) for p in self.scapy_results.values())}\n\n")
            
            # Detalhes
            for target, data in self.nmap_results.items():
                f.write(f"\n{'='*60}\n")
                f.write(f"HOST: {target}\n")
                f.write(f"{'='*60}\n\n")
                
                if data and data.get('parsed'):
                    for svc in data['parsed']:
                        f.write(f"  ✅ {svc['port']}/{svc['protocol']} - {svc['service']}")
                        if svc['product']:
                            f.write(f" {svc['product']} {svc['version']}".strip())
                        if svc['os']:
                            f.write(f" (OS: {svc['os']})")
                        f.write("\n")
                else:
                    f.write(data.get('stdout', 'Sem dados detalhados\n'))
                f.write("\n")
        
        print(f"\n{CORES['GREEN']}[+] Relatório TXT salvo: {filename}{CORES['RESET']}")

def expand_targets(target_spec):
    """Expande especificação de alvos"""
    targets = []
    
    try:
        # CIDR
        network = ip_network(target_spec, strict=False)
        targets = [str(ip) for ip in network.hosts()]
    except:
        try:
            # Intervalo
            if '-' in target_spec and not target_spec.startswith('-'):
                parts = target_spec.split('-')
                if len(parts) == 2 and '.' in parts[0]:
                    start_ip = ip_address(parts[0])
                    end_ip = ip_address(parts[1])
                    current = int(start_ip)
                    end = int(end_ip)
                    while current <= end:
                        targets.append(str(ip_address(current)))
                        current += 1
                else:
                    targets = [target_spec]
            else:
                # Lista ou único
                if ',' in target_spec:
                    targets = [ip.strip() for ip in target_spec.split(',')]
                else:
                    targets = [target_spec]
        except:
            targets = [target_spec]
    
    return sorted(targets)

def expand_ports(port_spec):
    """Expande especificação de portas"""
    ports = set()
    
    # Top portas mais comuns (otimização)
    top_ports = [21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080]
    
    if port_spec == "top":
        return top_ports
    
    for part in port_spec.split(','):
        part = part.strip()
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    
    return sorted(ports)

def main():
    parser = argparse.ArgumentParser(
        description="Scanner Profissional de Redes (Scapy + Nmap)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
{CORES['BOLD']}EXEMPLOS DE USO:{CORES['RESET']}
  {CORES['CYAN']}python3 scanner.py 192.168.1.0/24 -p top{CORES['RESET']}          # Scan rápido (top 20 portas)
  {CORES['CYAN']}python3 scanner.py 192.168.1.1 -p 1-1000{CORES['RESET']}          # Scan completo em 1 host
  {CORES['CYAN']}python3 scanner.py 192.168.1.0/24 -p 22,80,443 -v{CORES['RESET']} # Scan específico + verbose
  
{CORES['BOLD']}OPÇÕES DE VELOCIDADE:{CORES['RESET']}
  -d 0.001   # Ultra rápido (muito ruído)
  -d 0.01    # Padrão (balanceado)
  -d 0.1     # Lento (discreto)
  
  -w 1000    # Muitas threads (mais rápido)
  -w 500     # Padrão
  -w 100     # Menos threads (mais lento)
        """
    )
    
    parser.add_argument("target", help="Alvo: IP, CIDR, intervalo ou lista")
    parser.add_argument("-p", "--ports", default="top", 
                       help="Portas: 'top', '1-1000', '22,80,443' (default: top 20)")
    parser.add_argument("-d", "--delay", type=float, default=0.01, 
                       help="Delay entre pacotes (default: 0.01s)")
    parser.add_argument("-t", "--timeout", type=float, default=0.3, 
                       help="Timeout por porta (default: 0.3s)")
    parser.add_argument("-w", "--workers", type=int, default=500, 
                       help="Threads simultâneas (default: 500)")
    parser.add_argument("-o", "--output", help="Arquivo de saída (.json, .csv, .txt)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Modo verbose")
    parser.add_argument("--skip-nmap", action="store_true", 
                       help="Pular fase 2 (apenas scan rápido)")
    parser.add_argument("--no-color", action="store_true", 
                       help="Desabilitar cores no terminal")
    
    args = parser.parse_args()
    
    # Desabilita cores se necessário
    if args.no_color:
        for chave in CORES:
            CORES[chave] = ''
    
    # Verifica root
    is_root = check_root()
    
    # Informações do scan
    scan_info = {
        'datetime': datetime.now().isoformat(),
        'command': ' '.join(sys.argv),
        'target': args.target,
        'ports': args.ports,
        'total_hosts': 0,
        'total_time': 0,
        'root': is_root
    }
    
    start_total = time.time()
    
    # Expande alvos
    print(f"\n{CORES['CYAN']}🔍 Expandindo alvos: {args.target}{CORES['RESET']}")
    targets = expand_targets(args.target)
    scan_info['total_hosts'] = len(targets)
    print(f"   {CORES['GREEN']}✅{CORES['RESET']} {len(targets)} hosts encontrados")
    
    # Expande portas
    ports = expand_ports(args.ports)
    print(f"{CORES['CYAN']}🔍 Portas alvo:{CORES['RESET']} {len(ports)} ({min(ports)}-{max(ports)})")
    
    # FASE 1: Scan rápido com Scapy
    fast_scanner = FastPortScanner(
        timeout=args.timeout,
        delay=args.delay,
        max_workers=args.workers,
        verbose=args.verbose
    )
    
    open_ports = fast_scanner.scan_network(targets, ports)
    
    # FASE 2: Scan detalhado com Nmap
    nmap_results = {}
    
    if not args.skip_nmap and open_ports:
        nmap_scanner = NmapScanner(verbose=args.verbose)
        nmap_results = nmap_scanner.scan_all(open_ports)
    
    # Remove checkpoint após sucesso
    if os.path.exists("checkpoint.json") and not interrupted:
        os.remove("checkpoint.json")
    
    # Gera relatórios
    total_time = time.time() - start_total
    scan_info['total_time'] = total_time
    
    if args.output and (open_ports or nmap_results):
        report = ReportGenerator(open_ports, nmap_results, scan_info)
        
        if args.output.endswith('.json'):
            report.save_json(args.output)
        elif args.output.endswith('.csv'):
            report.save_csv(args.output)
        elif args.output.endswith('.txt'):
            report.save_txt(args.output)
        else:
            # Detecta pela extensão ou default para JSON
            if '.' not in args.output:
                args.output += '.json'
                report.save_json(args.output)
            else:
                print(f"{CORES['RED']}[!] Extensão não suportada. Use .json, .csv ou .txt{CORES['RESET']}")
    
    # Resumo final
    print(f"\n{CORES['BOLD']}{'='*70}{CORES['RESET']}")
    print(f"{CORES['BOLD']}🏁 SCAN CONCLUÍDO!{CORES['RESET']}")
    if interrupted:
        print(f"{CORES['YELLOW']}⚠️  Scan interrompido pelo usuário{CORES['RESET']}")
    print(f"{CORES['BOLD']}{'='*70}{CORES['RESET']}")
    print(f"Tempo total: {total_time:.2f} segundos")
    print(f"Hosts escaneados: {len(targets)}")
    print(f"Hosts com portas abertas: {len(open_ports)}")
    
    if open_ports:
        total_ports = sum(len(ports) for ports in open_ports.values())
        print(f"Total de portas abertas encontradas: {total_ports}")
        
        if not args.skip_nmap and nmap_results:
            print(f"Scans Nmap realizados: {len(nmap_results)}")
    
    print(f"{CORES['BOLD']}{'='*70}{CORES['RESET']}\n")

if __name__ == "__main__":
    main()
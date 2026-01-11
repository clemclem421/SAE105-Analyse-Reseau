#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SAE1.05 - Traiter des Données
Programme 1: Parser de fichier tcpdump
Extrait les données du fichier DumpFile.txt et génère un CSV exploitable
Compatible avec l'interface web Network Analyzer
"""

import re
import csv
from collections import Counter, defaultdict
from datetime import datetime

class TcpdumpParser:
    """Classe pour parser les fichiers tcpdump"""
    
    def __init__(self, input_file):
        self.input_file = input_file
        self.packets = []
        self.stats = {
            'total_packets': 0,
            'ip_sources': Counter(),
            'protocols': Counter(),
            'total_bytes': 0
        }
    
    def parse_line(self, line):
        """
        Parse une ligne tcpdump et extrait les informations
        
        Args:
            line (str): Ligne du fichier tcpdump
            
        Returns:
            dict: Dictionnaire avec les données extraites ou None
        """
        # Pattern pour le timestamp
        timestamp_pattern = r'^(\d{2}:\d{2}:\d{2}\.\d+)'
        timestamp_match = re.search(timestamp_pattern, line)
        
        if not timestamp_match:
            return None
        
        timestamp = timestamp_match.group(1)
        
        # Pattern pour les IPs (format: IP source > destination)
        ip_pattern = r'IP\s+([^\s]+)\s+>\s+([^\s:]+)'
        ip_match = re.search(ip_pattern, line)
        
        if not ip_match:
            return None
        
        ip_source_raw = ip_match.group(1)
        ip_dest_raw = ip_match.group(2)
        
        # Nettoyer les IPs (enlever les ports)
        ip_source = self._clean_ip(ip_source_raw)
        ip_dest = self._clean_ip(ip_dest_raw)
        
        # Déterminer le protocole
        protocole = self._determine_protocol(line)
        
        # Extraire les ports
        port_source = self._extract_port(ip_source_raw, is_source=True)
        port_dest = self._extract_port(line, is_source=False)
        
        # Extraire la longueur du paquet
        length_pattern = r'length\s+(\d+)'
        length_match = re.search(length_pattern, line)
        longueur = length_match.group(1) if length_match else "0"
        
        # Extraire les flags TCP
        flags_pattern = r'Flags\s+\[([^\]]+)\]'
        flags_match = re.search(flags_pattern, line)
        flags = flags_match.group(1) if flags_match else ""
        
        return {
            'timestamp': timestamp,
            'ip_source': ip_source,
            'ip_destination': ip_dest,
            'protocole': protocole,
            'port_source': port_source,
            'port_destination': port_dest,
            'longueur': longueur,
            'flags': flags,
            'status': 'Normal'  # Sera mis à jour lors de l'analyse
        }
    
    def _clean_ip(self, ip_string):
        """Nettoie une chaîne IP en enlevant les ports et domaines"""
        # Enlever le port si présent
        ip_clean = ip_string.split(':')[0]
        
        # Si c'est un nom de domaine, le garder tel quel
        if not re.match(r'^\d+\.\d+\.\d+\.\d+', ip_clean):
            # C'est probablement un hostname
            return ip_clean.split('.')[0] if '.' in ip_clean else ip_clean
        
        return ip_clean
    
    def _determine_protocol(self, line):
        """Détermine le protocole à partir de la ligne"""
        line_upper = line.upper()
        
        if 'SSH' in line_upper or ':22' in line or '.22 >' in line:
            return 'SSH'
        elif 'DNS' in line_upper or 'DOMAIN' in line_upper or 'PTR?' in line:
            return 'DNS'
        elif 'HTTP' in line_upper:
            return 'HTTP'
        elif 'HTTPS' in line_upper or ':443' in line:
            return 'HTTPS'
        elif 'ICMP' in line_upper:
            return 'ICMP'
        elif 'UDP' in line_upper:
            return 'UDP'
        else:
            return 'TCP'
    
    def _extract_port(self, text, is_source=True):
        """Extrait le numéro de port"""
        if is_source:
            port_pattern = r'\.(\d+)\s*>'
        else:
            port_pattern = r'>.*?\.(\d+):'
        
        port_match = re.search(port_pattern, text)
        return port_match.group(1) if port_match else "0"
    
    def parse_file(self):
        """
        Parse le fichier tcpdump complet
        
        Returns:
            list: Liste des paquets parsés
        """
        print(f"[+] Ouverture du fichier: {self.input_file}")
        
        try:
            with open(self.input_file, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
        except FileNotFoundError:
            print(f"[!] ERREUR: Fichier '{self.input_file}' introuvable!")
            return []
        
        print(f"[+] {len(lines)} lignes détectées")
        print("[+] Parsing en cours...\n")
        
        for i, line in enumerate(lines, 1):
            packet = self.parse_line(line)
            
            if packet:
                self.packets.append(packet)
                self.stats['total_packets'] += 1
                self.stats['ip_sources'][packet['ip_source']] += 1
                self.stats['protocols'][packet['protocole']] += 1
                
                try:
                    self.stats['total_bytes'] += int(packet['longueur'])
                except:
                    pass
            
            # Afficher la progression
            if i % 500 == 0:
                print(f"    Progression: {i}/{len(lines)} lignes traitées...")
        
        print(f"\n[✓] Parsing terminé!")
        print(f"[✓] {self.stats['total_packets']} paquets extraits avec succès\n")
        
        return self.packets
    
    def identify_suspicious_activities(self):
        """
        Identifie les activités suspectes
        
        Returns:
            list: Liste des IPs suspectes
        """
        print("="*60)
        print("🔍 ANALYSE DES ACTIVITÉS SUSPECTES")
        print("="*60)
        
        suspicious_ips = []
        threshold = self.stats['total_packets'] * 0.10  # 10% du trafic
        
        # Activité suspecte 1: Trafic SSH massif
        ssh_packets = [p for p in self.packets if p['protocole'] == 'SSH']
        
        if ssh_packets:
            ssh_sources = Counter([p['ip_source'] for p in ssh_packets])
            top_ssh = ssh_sources.most_common(1)[0] if ssh_sources else None
            
            if top_ssh and top_ssh[1] > threshold:
                percentage = (top_ssh[1] / self.stats['total_packets']) * 100
                print(f"\n ACTIVITÉ SUSPECTE #1: Trafic SSH Massif")
                print(f"   IP Source: {top_ssh[0]}")
                print(f"   Paquets SSH: {top_ssh[1]:,} ({percentage:.1f}% du trafic total)")
                print(f"     Hypothèse: Exfiltration de données via tunnel SSH")
                
                suspicious_ips.append({
                    'type': 'DDoS Attack Pattern',
                    'ip': top_ssh[0],
                    'packets': top_ssh[1],
                    'severity': 'high'
                })
        
        # Activité suspecte 2: Requêtes DNS anormales
        dns_packets = [p for p in self.packets if p['protocole'] == 'DNS']
        
        if dns_packets:
            dns_count = len(dns_packets)
            dns_percentage = (dns_count / self.stats['total_packets']) * 100
            
            print(f"\n ACTIVITÉ SUSPECTE #2: Requêtes DNS Anormales")
            print(f"   Nombre de requêtes DNS: {dns_count:,} ({dns_percentage:.1f}%)")
            print(f"     Hypothèse: Reconnaissance réseau ou communication C&C")
            
            # Trouver l'IP source principale DNS
            dns_sources = Counter([p['ip_source'] for p in dns_packets])
            if dns_sources:
                top_dns = dns_sources.most_common(1)[0]
                suspicious_ips.append({
                    'type': 'Data Exfiltration',
                    'ip': top_dns[0],
                    'volume': f"{self.stats['total_bytes'] / 1024 / 1024 / 1024:.2f} GB",
                    'severity': 'high'
                })
        
        # Marquer les paquets suspects dans la liste
        suspect_ips_set = {item['ip'] for item in suspicious_ips}
        for packet in self.packets:
            if packet['ip_source'] in suspect_ips_set:
                packet['status'] = 'Suspicious'
        
        print("\n" + "="*60 + "\n")
        
        return suspicious_ips
    
    def print_statistics(self):
        """Affiche les statistiques globales"""
        print("="*60)
        print("📊 STATISTIQUES GLOBALES")
        print("="*60)
        print(f"Total de paquets analysés: {self.stats['total_packets']:,}")
        print(f"Volume total: {self.stats['total_bytes']:,} bytes "
              f"({self.stats['total_bytes']/1024:.2f} KB / "
              f"{self.stats['total_bytes']/1024/1024:.2f} MB)")
        print(f"Nombre d'IPs sources uniques: {len(self.stats['ip_sources'])}")
        
        print("\n--- Top 5 IPs Sources ---")
        for ip, count in self.stats['ip_sources'].most_common(5):
            percentage = (count / self.stats['total_packets']) * 100
            print(f"  {ip}: {count:,} paquets ({percentage:.1f}%)")
        
        print("\n--- Répartition par Protocole ---")
        for proto, count in self.stats['protocols'].most_common():
            percentage = (count / self.stats['total_packets']) * 100
            print(f"  {proto}: {count:,} paquets ({percentage:.1f}%)")
        
        print("="*60 + "\n")
    
    def export_to_csv(self, output_file='resultats_reseau.csv'):
        """
        Exporte les données en CSV
        
        Args:
            output_file (str): Nom du fichier CSV de sortie
        """
        print(f"[+] Génération du fichier CSV: {output_file}")
        
        with open(output_file, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['timestamp', 'ip_source', 'ip_destination', 'protocole',
                         'port_source', 'port_destination', 'longueur', 'flags', 'status']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames, delimiter=';')
            
            writer.writeheader()
            writer.writerows(self.packets)
        
        print(f"[✓] CSV généré avec succès: {output_file}")
        print(f"[✓] {len(self.packets)} lignes écrites\n")


def main():
    """Fonction principale"""
    print("\n" + "="*60)
    print("  SAE1.05 - PARSER TCPDUMP")
    print("  Network Traffic Analysis Tool")
    print("="*60 + "\n")
    
    # Fichiers d'entrée et de sortie
    input_file = "DumpFile.txt"
    output_file = "resultats_reseau.csv"
    
    # Créer le parser
    parser = TcpdumpParser(input_file)
    
    # Parser le fichier
    packets = parser.parse_file()
    
    if not packets:
        print("[!] Aucune donnée extraite. Vérifiez le fichier d'entrée.")
        return
    
    # Afficher les statistiques
    parser.print_statistics()
    
    # Identifier les activités suspectes
    suspicious = parser.identify_suspicious_activities()
    
    # Exporter en CSV
    parser.export_to_csv(output_file)
    
    print("="*60)
    print(" TRAITEMENT TERMINÉ AVEC SUCCÈS")
    print("="*60)
    print(f"\n Fichier de sortie: {output_file}")
    print(f" Activités suspectes détectées: {len(suspicious)}")
    print(f"\n Étape suivante: Exécutez 'python analyse_reseau.py' pour générer le rapport HTML\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
import argparse
import json
import time
import logging
from scapy.all import sniff, ARP
from collections import defaultdict
from threading import Timer
import os

CONFIG_FILE = 'arp-detect.json'

def load_config():
    try:
        with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
            config = json.load(f)
        params = {}
        for item in config.get('parameters', []):
            key = item['keyword'].lstrip('-')
            params[key] = item
        return params
    except Exception as e:
        print(f"加载配置文件失败: {e}")
        return {}

def parse_args():
    config = load_config()
    
    parser = argparse.ArgumentParser(
        description='ARP 欺骗检测器 - 持续监听 ARP 报文，检测 MAC 地址跳变'
    )
    
    parser.add_argument(
        '--interface', '-i',
        type=str,
        default=config.get('interface', {}).get('default', 'eth0'),
        help=config.get('interface', {}).get('desc', '监听的网卡名称')
    )
    
    parser.add_argument(
        '--gateway', '-g',
        type=str,
        default=config.get('gateway', {}).get('default', '192.168.1.1'),
        help=config.get('gateway', {}).get('desc', '网关 IP 地址')
    )
    
    parser.add_argument(
        '--learn-time', '-lt',
        type=int,
        default=int(config.get('learn-time', {}).get('default', '300')),
        help=config.get('learn-time', {}).get('desc', '学习周期（秒）')
    )
    
    parser.add_argument(
        '--log-path', '-lp',
        type=str,
        default=config.get('log-path', {}).get('default', '/var/log/arp-alerts.log'),
        help=config.get('log-path', {}).get('desc', '告警日志文件路径')
    )
    
    parser.add_argument(
        '--debounce-time', '-dt',
        type=int,
        default=int(config.get('debounce-time', {}).get('default', '10')),
        help=config.get('debounce-time', {}).get('desc', '去抖动时间（秒）')
    )
    
    parser.add_argument(
        '--learn-count', '-lc',
        type=int,
        default=int(config.get('learn-count', {}).get('default', '3')),
        help=config.get('learn-count', {}).get('desc', '学习次数阈值')
    )
    
    return parser.parse_args()

class ARPSpoofDetector:
    def __init__(self, interface, gateway, learn_time, log_path, debounce_time, learn_count):
        self.interface = interface
        self.gateway = gateway
        self.learn_time = learn_time
        self.log_path = log_path
        self.debounce_time = debounce_time
        self.learn_count = learn_count
        
        self.ip_mac_learned = defaultdict(list)
        self.ip_mac_stable = {}
        self.ip_mac_count = defaultdict(int)
        self.ip_mac_last_seen = {}
        self.temp_changes = {}
        self.timers = {}
        self.is_learning = True
        self.start_time = time.time()
        
        self.setup_logger()
        
    def setup_logger(self):
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        self.logger = logging.getLogger('ARPDetection')
        self.logger.setLevel(logging.INFO)
        
        file_handler = logging.FileHandler(self.log_path, encoding='utf-8')
        file_handler.setLevel(logging.INFO)
        
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)
        
        self.logger.addHandler(file_handler)
        self.logger.addHandler(console_handler)
    
    def log_alert(self, message, level='WARNING'):
        if level == 'CRITICAL':
            self.logger.critical(message)
        else:
            self.logger.warning(message)
    
    def print_status(self):
        print("\n" + "="*60)
        print(f"ARP 欺骗检测器 - 状态报告")
        print("="*60)
        print(f"监听网卡: {self.interface}")
        print(f"网关 IP: {self.gateway}")
        print(f"学习状态: {'学习中' if self.is_learning else '监控中'}")
        if self.is_learning:
            remaining = max(0, self.learn_time - int(time.time() - self.start_time))
            print(f"学习剩余时间: {remaining} 秒")
        print(f"已学习的稳定 IP-MAC 映射数: {len(self.ip_mac_stable)}")
        if self.gateway in self.ip_mac_stable:
            print(f"网关 MAC: {self.ip_mac_stable[self.gateway]}")
        print(f"临时待确认的变化数: {len(self.temp_changes)}")
        print("="*60 + "\n")
    
    def confirm_change(self, ip, new_mac, attacker_mac):
        if ip not in self.temp_changes:
            return
        
        old_mac = self.ip_mac_stable.get(ip)
        
        if old_mac == new_mac:
            if ip in self.temp_changes:
                del self.temp_changes[ip]
            return
        
        if ip == self.gateway:
            message = (f"[严重告警] 网关 MAC 地址发生变化！"
                      f"网关 IP: {ip}, 原 MAC: {old_mac}, 新 MAC: {new_mac}, "
                      f"攻击源 MAC: {attacker_mac}")
            self.log_alert(message, level='CRITICAL')
            print("\n" + "!"*60)
            print("!! GATEWAY MAC ADDRESS CHANGED - ARP SPOOFING DETECTED !!")
            print("!"*60 + "\n")
        else:
            message = (f"[告警] IP 地址 {ip} 的 MAC 地址发生变化！"
                      f"原 MAC: {old_mac}, 新 MAC: {new_mac}, "
                      f"攻击源 MAC: {attacker_mac}")
            self.log_alert(message)
        
        self.ip_mac_stable[ip] = new_mac
        
        if ip in self.temp_changes:
            del self.temp_changes[ip]
    
    def process_arp_packet(self, packet):
        if not packet.haslayer(ARP):
            return
        
        arp_layer = packet[ARP]
        
        if arp_layer.op in [1, 2]:
            src_ip = arp_layer.psrc
            src_mac = arp_layer.hwsrc
            
            if src_ip == '0.0.0.0' or src_mac == '00:00:00:00:00:00':
                return
            
            current_time = time.time()
            
            if self.is_learning:
                self.learn_arp(src_ip, src_mac, current_time)
            else:
                self.monitor_arp(src_ip, src_mac, current_time)
    
    def learn_arp(self, src_ip, src_mac, current_time):
        if src_mac not in self.ip_mac_learned[src_ip]:
            self.ip_mac_learned[src_ip].append(src_mac)
            print(f"[学习] 发现新映射: {src_ip} -> {src_mac}")
        
        self.ip_mac_count[(src_ip, src_mac)] += 1
        self.ip_mac_last_seen[(src_ip, src_mac)] = current_time
        
        if self.ip_mac_count[(src_ip, src_mac)] >= self.learn_count:
            if src_ip not in self.ip_mac_stable:
                self.ip_mac_stable[src_ip] = src_mac
                print(f"[学习完成] 确认稳定映射: {src_ip} -> {src_mac}")
            elif self.ip_mac_stable[src_ip] != src_mac:
                pass
        
        if current_time - self.start_time >= self.learn_time:
            self.is_learning = False
            print("\n" + "*"*60)
            print("学习周期结束，进入监控模式")
            print("*"*60 + "\n")
            self.print_status()
    
    def monitor_arp(self, src_ip, src_mac, current_time):
        if src_ip in self.ip_mac_stable:
            expected_mac = self.ip_mac_stable[src_ip]
            
            if src_mac != expected_mac:
                print(f"[检测] 发现 MAC 变化: {src_ip} -> {src_mac} (预期: {expected_mac})")
                
                if src_ip in self.temp_changes:
                    change_data = self.temp_changes[src_ip]
                    if change_data['new_mac'] == src_mac:
                        pass
                    else:
                        if src_ip in self.timers:
                            self.timers[src_ip].cancel()
                        self.temp_changes[src_ip] = {
                            'old_mac': expected_mac,
                            'new_mac': src_mac,
                            'attacker_mac': src_mac,
                            'first_seen': current_time
                        }
                        
                        timer = Timer(self.debounce_time, self.confirm_change, 
                                     args=(src_ip, src_mac, src_mac))
                        timer.daemon = True
                        timer.start()
                        self.timers[src_ip] = timer
                else:
                    self.temp_changes[src_ip] = {
                        'old_mac': expected_mac,
                        'new_mac': src_mac,
                        'attacker_mac': src_mac,
                        'first_seen': current_time
                    }
                    
                    timer = Timer(self.debounce_time, self.confirm_change, 
                                 args=(src_ip, src_mac, src_mac))
                    timer.daemon = True
                    timer.start()
                    self.timers[src_ip] = timer
            else:
                if src_ip in self.temp_changes:
                    if src_ip in self.timers:
                        self.timers[src_ip].cancel()
                    del self.temp_changes[src_ip]
                    print(f"[恢复] IP {src_ip} 的 MAC 地址已恢复为 {src_mac}")
        
        else:
            if src_mac not in self.ip_mac_learned[src_ip]:
                self.ip_mac_learned[src_ip].append(src_mac)
                print(f"[发现] 发现新主机: {src_ip} -> {src_mac}")
            
            self.ip_mac_count[(src_ip, src_mac)] += 1
            self.ip_mac_last_seen[(src_ip, src_mac)] = current_time
            
            if self.ip_mac_count[(src_ip, src_mac)] >= self.learn_count:
                if src_ip not in self.ip_mac_stable:
                    self.ip_mac_stable[src_ip] = src_mac
                    print(f"[确认] 新主机稳定: {src_ip} -> {src_mac}")
    
    def start(self):
        print("="*60)
        print("ARP 欺骗检测器启动")
        print("="*60)
        print(f"监听网卡: {self.interface}")
        print(f"网关 IP: {self.gateway}")
        print(f"学习周期: {self.learn_time} 秒")
        print(f"去抖动时间: {self.debounce_time} 秒")
        print(f"学习次数阈值: {self.learn_count} 次")
        print(f"告警日志路径: {self.log_path}")
        print("="*60)
        print("开始学习模式，正在收集 ARP 报文...")
        print("="*60)
        
        sniff(
            iface=self.interface,
            prn=self.process_arp_packet,
            filter="arp",
            store=0
        )

def main():
    args = parse_args()
    
    detector = ARPSpoofDetector(
        interface=args.interface,
        gateway=args.gateway,
        learn_time=args.learn_time,
        log_path=args.log_path,
        debounce_time=args.debounce_time,
        learn_count=args.learn_count
    )
    
    try:
        detector.start()
    except KeyboardInterrupt:
        print("\n\n用户中断，停止监听")
        detector.print_status()

if __name__ == '__main__':
    main()

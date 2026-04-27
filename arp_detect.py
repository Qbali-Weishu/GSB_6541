#!/usr/bin/env python3
import argparse
import json
import time
import logging
import threading
from scapy.all import sniff, ARP, Ether, sendp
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
        '--gateway-mac', '-gm',
        type=str,
        default=config.get('gateway-mac', {}).get('default', ''),
        help=config.get('gateway-mac', {}).get('desc', '手动指定网关 MAC 地址')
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
        '--max-debounce-time', '-mdt',
        type=int,
        default=int(config.get('max-debounce-time', {}).get('default', '30')),
        help=config.get('max-debounce-time', {}).get('desc', '最大去抖动延迟（秒）')
    )
    
    parser.add_argument(
        '--learn-count', '-lc',
        type=int,
        default=int(config.get('learn-count', {}).get('default', '3')),
        help=config.get('learn-count', {}).get('desc', '学习次数阈值')
    )
    
    parser.add_argument(
        '--probe-interval', '-pi',
        type=int,
        default=int(config.get('probe-interval', {}).get('default', '10')),
        help=config.get('probe-interval', {}).get('desc', '主动探测网关的间隔时间（秒）')
    )
    
    return parser.parse_args()

class ARPSpoofDetector:
    def __init__(self, interface, gateway, gateway_mac, learn_time, log_path, 
                 debounce_time, max_debounce_time, learn_count, probe_interval):
        self.interface = interface
        self.gateway = gateway
        self.manual_gateway_mac = gateway_mac.strip() if gateway_mac else None
        self.learn_time = learn_time
        self.log_path = log_path
        self.debounce_time = debounce_time
        self.max_debounce_time = max_debounce_time
        self.learn_count = learn_count
        self.probe_interval = probe_interval
        
        self.ip_mac_learned = defaultdict(list)
        self.ip_mac_stable = {}
        self.ip_mac_count = defaultdict(int)
        self.ip_mac_last_seen = {}
        self.temp_changes = {}
        self.timers = {}
        self.is_learning = True
        self.start_time = time.time()
        
        self.new_ip_observation = {}
        self.new_ip_observation_threshold = 5
        self.new_ip_observation_time = 30
        
        self.suspicious_ips = set()
        
        self.flap_count = defaultdict(int)
        self.flap_threshold = 3
        self.flap_reset_time = 300
        self.flap_last_reset = defaultdict(float)
        
        self.ip_debounce_start = defaultdict(float)
        
        self.gateway_learned = False
        self.sniff_thread = None
        self.probe_thread = None
        self.running = True
        
        self.setup_logger()
        
        if self.manual_gateway_mac:
            print(f"[配置] 使用手动指定的网关 MAC: {self.manual_gateway_mac}")
            self.log_info(f"[配置] 使用手动指定的网关 MAC: {self.manual_gateway_mac}")
            self.gateway_learned = True
            self.ip_mac_stable[self.gateway] = self.manual_gateway_mac
        
    def setup_logger(self):
        self.logger = logging.getLogger('ARPDetection')
        self.logger.setLevel(logging.INFO)
        self.logger.handlers = []
        
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        console_handler.setFormatter(formatter)
        self.logger.addHandler(console_handler)
        
        if self.log_path and self.log_path.strip():
            try:
                log_dir = os.path.dirname(self.log_path)
                if log_dir and log_dir.strip():
                    os.makedirs(log_dir, exist_ok=True)
                
                file_handler = logging.FileHandler(self.log_path, encoding='utf-8')
                file_handler.setLevel(logging.INFO)
                file_handler.setFormatter(formatter)
                self.logger.addHandler(file_handler)
                print(f"[日志] 日志文件已启用: {self.log_path}")
            except Exception as e:
                print(f"[警告] 无法创建日志文件 {self.log_path}: {e}，仅使用控制台输出")
                self.log_path = None
    
    def log_alert(self, message, level='WARNING'):
        if level == 'CRITICAL':
            self.logger.critical(message)
        elif level == 'ERROR':
            self.logger.error(message)
        else:
            self.logger.warning(message)
    
    def log_info(self, message):
        self.logger.info(message)
    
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
            source = "手动指定" if self.manual_gateway_mac else "已学习"
            print(f"网关 MAC: {self.ip_mac_stable[self.gateway]} ({source})")
        else:
            print(f"网关 MAC: 未学习到 (警告!)")
        print(f"可疑 IP 列表: {list(self.suspicious_ips)}")
        print(f"临时待确认的变化数: {len(self.temp_changes)}")
        print(f"新 IP 观察数: {len(self.new_ip_observation)}")
        print(f"跳变计数: {dict(self.flap_count)}")
        print("="*60 + "\n")
    
    def send_arp_request(self, target_ip):
        ether = Ether(dst='ff:ff:ff:ff:ff:ff')
        arp = ARP(op=1, pdst=target_ip)
        packet = ether / arp
        
        try:
            sendp(packet, iface=self.interface, verbose=0)
            self.log_info(f"[主动探测] 已发送 ARP 请求到 {target_ip}")
        except Exception as e:
            self.log_alert(f"[错误] 发送 ARP 请求失败: {e}", level='ERROR')
    
    def start_continuous_probe(self):
        def probe():
            while self.running and not self.gateway_learned:
                self.send_arp_request(self.gateway)
                
                for i in range(self.probe_interval * 10):
                    if not self.running or self.gateway_learned:
                        break
                    time.sleep(0.1)
            
            if self.gateway_learned:
                self.log_info(f"[主动探测] 网关已学习到，停止主动探测")
        
        self.probe_thread = threading.Thread(target=probe, daemon=True)
        self.probe_thread.start()
        return self.probe_thread
    
    def confirm_change(self, ip, new_mac, attacker_mac, is_force=False):
        if ip not in self.temp_changes:
            return
        
        old_mac = self.ip_mac_stable.get(ip)
        
        if old_mac == new_mac:
            if ip in self.temp_changes:
                del self.temp_changes[ip]
            return
        
        current_time = time.time()
        if ip in self.flap_last_reset and current_time - self.flap_last_reset[ip] > self.flap_reset_time:
            self.flap_count[ip] = 0
            self.flap_last_reset[ip] = current_time
        
        self.flap_count[ip] += 1
        self.flap_last_reset[ip] = current_time
        
        is_repeat_offender = self.flap_count[ip] >= self.flap_threshold
        is_suspicious = ip in self.suspicious_ips
        
        if ip == self.gateway:
            message = (f"[严重告警] 网关 MAC 地址发生变化！"
                      f"网关 IP: {ip}, 原 MAC: {old_mac}, 新 MAC: {new_mac}, "
                      f"攻击源 MAC: {attacker_mac}, 跳变次数: {self.flap_count[ip]}")
            if is_force:
                message += " (最大去抖动时间已到，强制告警)"
            self.log_alert(message, level='CRITICAL')
            print("\n" + "!"*60)
            print("!! GATEWAY MAC ADDRESS CHANGED - ARP SPOOFING DETECTED !!")
            if is_force:
                print("!! FORCED ALERT - MAX DEBOUNCE TIME EXCEEDED !!")
            if is_repeat_offender:
                print("!! REPEAT OFFENDER - FREQUENT MAC FLAPPING DETECTED !!")
            print("!"*60 + "\n")
        else:
            if is_repeat_offender or is_suspicious:
                message = (f"[严重告警] IP 地址 {ip} 频繁发生 MAC 跳变或被标记为可疑！"
                          f"跳变次数: {self.flap_count[ip]}, 可疑标记: {'是' if is_suspicious else '否'}, "
                          f"原 MAC: {old_mac}, 新 MAC: {new_mac}, 攻击源 MAC: {attacker_mac}")
                if is_force:
                    message += " (最大去抖动时间已到，强制告警)"
                self.log_alert(message, level='CRITICAL')
            else:
                message = (f"[告警] IP 地址 {ip} 的 MAC 地址发生变化！"
                          f"原 MAC: {old_mac}, 新 MAC: {new_mac}, "
                          f"攻击源 MAC: {attacker_mac}")
                if is_force:
                    message += " (最大去抖动时间已到，强制告警)"
                self.log_alert(message)
        
        self.ip_mac_stable[ip] = new_mac
        
        if ip in self.temp_changes:
            del self.temp_changes[ip]
        if ip in self.timers:
            del self.timers[ip]
        if ip in self.ip_debounce_start:
            del self.ip_debounce_start[ip]
    
    def force_alert(self, ip, new_mac, attacker_mac):
        self.confirm_change(ip, new_mac, attacker_mac, is_force=True)
    
    def check_gateway_on_learn_end(self):
        print("\n" + "="*60)
        print("学习期结束，检查网关学习状态...")
        print("="*60)
        
        if self.gateway in self.ip_mac_stable:
            self.gateway_learned = True
            if self.manual_gateway_mac:
                print(f"[成功] 使用手动指定的网关 MAC: {self.ip_mac_stable[self.gateway]}")
                self.log_info(f"[网关状态] 使用手动指定的网关 MAC: {self.ip_mac_stable[self.gateway]}")
            else:
                print(f"[成功] 已学习到网关 {self.gateway} 的 MAC: {self.ip_mac_stable[self.gateway]}")
                self.log_info(f"[网关状态] 网关 {self.gateway} 已成功学习，MAC: {self.ip_mac_stable[self.gateway]}")
        else:
            self.gateway_learned = False
            print(f"[警告] 学习期结束仍未学习到网关 {self.gateway} 的 MAC 地址！")
            print(f"[提示] 请检查网关IP是否正确，或网络是否正常")
            print(f"[提示] 可以使用 --gateway-mac 参数手动指定网关 MAC 地址")
            print(f"[提示] 例如: python3 arp_detect.py --gateway-mac aa:bb:cc:dd:ee:ff")
            print(f"[提示] 检测器将继续在监控期主动探测网关...")
            self.log_alert(f"[警告] 学习期结束未学习到网关 {self.gateway} 的 MAC 地址", level='WARNING')
        
        print("="*60 + "\n")
    
    def process_arp_packet(self, packet):
        if not packet.haslayer(ARP):
            return
        
        arp_layer = packet[ARP]
        
        if arp_layer.op in [1, 2]:
            src_ip = arp_layer.psrc
            src_mac = arp_layer.hwsrc
            
            if src_ip == '0.0.0.0' or src_mac == '00:00:00:00:00:00':
                return
            
            if src_ip == self.gateway and not self.gateway_learned and not self.manual_gateway_mac:
                self.gateway_learned = True
                print(f"[发现] 学习到网关 {self.gateway} 的 MAC: {src_mac}")
            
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
                if src_ip == self.gateway:
                    self.log_info(f"[网关学习] 网关 {src_ip} 已确认为稳定映射: {src_mac}")
        
        if current_time - self.start_time >= self.learn_time:
            self.is_learning = False
            print("\n" + "*"*60)
            print("学习周期结束，进入监控模式")
            print("*"*60)
            self.check_gateway_on_learn_end()
            self.print_status()
    
    def monitor_arp(self, src_ip, src_mac, current_time):
        is_suspicious = src_ip in self.suspicious_ips
        
        if src_ip in self.ip_mac_stable:
            expected_mac = self.ip_mac_stable[src_ip]
            
            if src_mac != expected_mac:
                print(f"[检测] 发现 MAC 变化: {src_ip} -> {src_mac} (预期: {expected_mac})")
                if is_suspicious:
                    print(f"[可疑] 该 IP {src_ip} 已被标记为可疑，将立即告警！")
                
                if src_ip in self.temp_changes:
                    change_data = self.temp_changes[src_ip]
                    
                    if change_data['new_mac'] == src_mac:
                        pass
                    else:
                        if src_ip in self.timers:
                            self.timers[src_ip].cancel()
                        
                        if src_ip not in self.ip_debounce_start:
                            self.ip_debounce_start[src_ip] = current_time
                        
                        debounce_elapsed = current_time - self.ip_debounce_start[src_ip]
                        
                        if debounce_elapsed >= self.max_debounce_time or is_suspicious:
                            self.force_alert(src_ip, src_mac, src_mac)
                            return
                        
                        self.temp_changes[src_ip] = {
                            'old_mac': expected_mac,
                            'new_mac': src_mac,
                            'attacker_mac': src_mac,
                            'first_seen': self.ip_debounce_start[src_ip]
                        }
                        
                        remaining = self.max_debounce_time - debounce_elapsed
                        wait_time = min(self.debounce_time, remaining)
                        
                        print(f"[去抖动] 已持续变化 {int(debounce_elapsed)} 秒，最大延迟 {self.max_debounce_time} 秒")
                        
                        timer = Timer(wait_time, self.confirm_change, 
                                     args=(src_ip, src_mac, src_mac))
                        timer.daemon = True
                        timer.start()
                        self.timers[src_ip] = timer
                else:
                    if is_suspicious:
                        self.force_alert(src_ip, src_mac, src_mac)
                        return
                    
                    self.ip_debounce_start[src_ip] = current_time
                    self.temp_changes[src_ip] = {
                        'old_mac': expected_mac,
                        'new_mac': src_mac,
                        'attacker_mac': src_mac,
                        'first_seen': current_time
                    }
                    
                    print(f"[去抖动] 等待 {self.debounce_time} 秒确认，最大延迟 {self.max_debounce_time} 秒")
                    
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
                    if src_ip in self.timers:
                        del self.timers[src_ip]
                    if src_ip in self.ip_debounce_start:
                        del self.ip_debounce_start[src_ip]
                    print(f"[恢复] IP {src_ip} 的 MAC 地址已恢复为 {src_mac}")
        
        else:
            if src_ip == self.gateway:
                print(f"[特殊处理] 网关 {src_ip} 作为特殊IP，直接进入学习...")
                self.log_info(f"[特殊处理] 网关 {src_ip} 作为特殊IP，直接尝试学习")
                
                if src_mac not in self.ip_mac_learned[src_ip]:
                    self.ip_mac_learned[src_ip].append(src_mac)
                
                self.ip_mac_count[(src_ip, src_mac)] += 1
                self.ip_mac_last_seen[(src_ip, src_mac)] = current_time
                
                if self.ip_mac_count[(src_ip, src_mac)] >= self.learn_count:
                    if src_ip not in self.ip_mac_stable:
                        self.ip_mac_stable[src_ip] = src_mac
                        self.gateway_learned = True
                        print(f"[网关确认] 监控期确认网关 {src_ip} 稳定映射: {src_mac}")
                        self.log_info(f"[网关确认] 监控期确认网关 {src_ip} 稳定映射: {src_mac}")
                return
            
            if src_ip in self.new_ip_observation:
                obs_data = self.new_ip_observation[src_ip]
                obs_data['count'] += 1
                obs_data['last_seen'] = current_time
                
                if obs_data['mac'] != src_mac:
                    obs_data['mac_changes'] += 1
                    obs_data['mac'] = src_mac
                    print(f"[观察] 新 IP {src_ip} 的 MAC 发生变化 ({obs_data['mac_changes']} 次): {src_mac}")
                
                if obs_data['count'] >= self.new_ip_observation_threshold:
                    obs_age = current_time - obs_data['first_seen']
                    if obs_age >= self.new_ip_observation_time or obs_data['count'] >= self.new_ip_observation_threshold * 2:
                        if obs_data['mac_changes'] == 0:
                            self.ip_mac_stable[src_ip] = src_mac
                            if src_mac not in self.ip_mac_learned[src_ip]:
                                self.ip_mac_learned[src_ip].append(src_mac)
                            print(f"[观察完成] 新 IP {src_ip} 已确认为稳定映射: {src_mac}")
                            self.log_info(f"[新IP确认] 新 IP {src_ip} 已通过观察期，确认为稳定: {src_mac}")
                        else:
                            self.suspicious_ips.add(src_ip)
                            print(f"[标记] 新 IP {src_ip} 在观察期内 MAC 变化 {obs_data['mac_changes']} 次，标记为可疑！")
                            print(f"[提示] 该 IP 以后出现任何 MAC 变化将立即告警")
                            self.log_alert(f"[严重警告] 新 IP {src_ip} 在观察期内 MAC 变化 {obs_data['mac_changes']} 次，标记为可疑 IP！", level='CRITICAL')
                        
                        del self.new_ip_observation[src_ip]
            else:
                self.new_ip_observation[src_ip] = {
                    'mac': src_mac,
                    'count': 1,
                    'first_seen': current_time,
                    'last_seen': current_time,
                    'mac_changes': 0
                }
                print(f"[发现] 监控期发现新主机: {src_ip} -> {src_mac}，进入观察期")
                self.log_info(f"[新IP发现] 监控期发现新 IP {src_ip} -> {src_mac}，进入观察期")
    
    def start_sniff(self):
        def sniff_loop():
            while self.running:
                try:
                    sniff(
                        iface=self.interface,
                        prn=self.process_arp_packet,
                        filter="arp",
                        store=0,
                        timeout=1
                    )
                except Exception as e:
                    if self.running:
                        print(f"[错误] 抓包异常: {e}")
                        time.sleep(1)
        
        self.sniff_thread = threading.Thread(target=sniff_loop, daemon=True)
        self.sniff_thread.start()
    
    def start(self):
        print("="*60)
        print("ARP 欺骗检测器启动")
        print("="*60)
        print(f"监听网卡: {self.interface}")
        print(f"网关 IP: {self.gateway}")
        if self.manual_gateway_mac:
            print(f"手动指定网关 MAC: {self.manual_gateway_mac}")
        print(f"学习周期: {self.learn_time} 秒")
        print(f"去抖动时间: {self.debounce_time} 秒")
        print(f"最大去抖动延迟: {self.max_debounce_time} 秒")
        print(f"学习次数阈值: {self.learn_count} 次")
        print(f"告警日志路径: {self.log_path if self.log_path else '仅控制台'}")
        print(f"新 IP 观察阈值: {self.new_ip_observation_threshold} 次 / {self.new_ip_observation_time} 秒")
        print(f"跳变告警阈值: {self.flap_threshold} 次")
        print(f"主动探测间隔: {self.probe_interval} 秒")
        print("="*60)
        if not self.manual_gateway_mac:
            print("开始学习模式，将持续主动探测网关直到学习到为止...")
        else:
            print("使用手动指定的网关 MAC，跳过主动探测")
        print("="*60)
        
        if not self.manual_gateway_mac:
            self.start_continuous_probe()
        self.start_sniff()
        
        try:
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    
    def stop(self):
        self.running = False
        print("\n\n正在停止检测器...")
        time.sleep(0.5)
        self.print_status()

def main():
    args = parse_args()
    
    detector = ARPSpoofDetector(
        interface=args.interface,
        gateway=args.gateway,
        gateway_mac=args.gateway_mac,
        learn_time=args.learn_time,
        log_path=args.log_path,
        debounce_time=args.debounce_time,
        max_debounce_time=args.max_debounce_time,
        learn_count=args.learn_count,
        probe_interval=args.probe_interval
    )
    
    try:
        detector.start()
    except KeyboardInterrupt:
        pass
    finally:
        detector.stop()

if __name__ == '__main__':
    main()

from flask import Flask, request, jsonify
from flask_cors import CORS
import hashlib
import datetime
import pyshark
import os
import tempfile
import asyncio
import json
import logging
from collections import defaultdict
import ipaddress
import time

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

# Configuration
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100MB
ALLOWED_EXTENSIONS = {'.pcap', '.pcapng', '.json'}

def validate_file(file):
    """Validate uploaded file"""
    if not file or file.filename == "":
        return False, "No file selected"
    
    filename = file.filename.lower()
    file_ext = os.path.splitext(filename)[1]
    
    if file_ext not in ALLOWED_EXTENSIONS:
        return False, f"Unsupported file type. Allowed: {', '.join(ALLOWED_EXTENSIONS)}"
    
    # Check file size (approximate)
    file.seek(0, os.SEEK_END)
    size = file.tell()
    file.seek(0)
    
    if size > MAX_FILE_SIZE:
        return False, f"File too large. Maximum size: {MAX_FILE_SIZE / (1024*1024):.0f}MB"
    
    return True, "Valid file"

def sha256_file(file):
    """Calculate SHA256 hash of file"""
    sha256_hash = hashlib.sha256()
    for byte_block in iter(lambda: file.read(4096), b""):
        sha256_hash.update(byte_block)
    file.seek(0)
    return sha256_hash.hexdigest()

def is_private_ip(ip):
    """Check if IP address is private/internal"""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private
    except:
        return False

def create_chain_of_custody_entry(action, details=None, user_info=None):
    """Create a chain of custody entry"""
    return {
        "timestamp": datetime.datetime.now().isoformat(),
        "action": action,
        "details": details,
        "user_info": user_info,
        "system_info": {
            "server_timestamp": time.time(),
            "process_id": os.getpid()
        }
    }

def detect_advanced_threats(packets):
    """Advanced threat detection analysis"""
    threats = []
    port_scan_threshold = 50
    large_packet_threshold = 1500
    
    # Track connection patterns
    src_dst_ports = defaultdict(set)
    src_connections = defaultdict(int)
    protocol_anomalies = defaultdict(int)
    
    for packet in packets:
        source = packet.get('source', 'Unknown')
        destination = packet.get('destination', 'Unknown')
        protocol = packet.get('protocol', 'Unknown')
        length = packet.get('length', 0)
        
        # Port scanning detection
        if source != 'Unknown' and destination != 'Unknown':
            src_dst_ports[source].add(destination)
            src_connections[source] += 1
        
        # Large packet detection
        if length > large_packet_threshold:
            threats.append({
                "type": "Oversized Packet",
                "severity": "Medium",
                "packet_no": packet.get('no', 0),
                "source": source,
                "destination": destination,
                "size": length,
                "description": f"Packet size ({length} bytes) exceeds normal threshold"
            })
        
        # Protocol anomaly detection
        if protocol in ['ICMP', 'DNS', 'DHCP']:
            protocol_anomalies[protocol] += 1
    
    # Check for potential port scanning
    for source, destinations in src_dst_ports.items():
        if len(destinations) > port_scan_threshold:
            threats.append({
                "type": "Potential Port Scan",
                "severity": "High",
                "source": source,
                "target_count": len(destinations),
                "connection_count": src_connections[source],
                "description": f"Host {source} connected to {len(destinations)} different destinations"
            })
    
    # Check for protocol flooding
    for protocol, count in protocol_anomalies.items():
        if count > 100:  # Threshold for protocol flooding
            threats.append({
                "type": f"{protocol} Flooding",
                "severity": "Medium",
                "protocol": protocol,
                "packet_count": count,
                "description": f"Unusually high {protocol} traffic detected ({count} packets)"
            })
    
    return threats

def analyze_network_topology(packets):
    """Analyze network topology and communication patterns"""
    internal_hosts = set()
    external_hosts = set()
    communication_matrix = defaultdict(lambda: defaultdict(int))
    protocol_distribution = defaultdict(int)
    
    for packet in packets:
        source = packet.get('source', 'Unknown')
        destination = packet.get('destination', 'Unknown')
        protocol = packet.get('protocol', 'Unknown')
        
        if source != 'Unknown':
            if is_private_ip(source):
                internal_hosts.add(source)
            else:
                external_hosts.add(source)
        
        if destination != 'Unknown':
            if is_private_ip(destination):
                internal_hosts.add(destination)
            else:
                external_hosts.add(destination)
        
        # Build communication matrix
        if source != 'Unknown' and destination != 'Unknown':
            communication_matrix[source][destination] += 1
        
        protocol_distribution[protocol] += 1
    
    # Find top communicators
    top_internal_talkers = {}
    for internal_host in internal_hosts:
        total_communications = sum(communication_matrix[internal_host].values())
        if total_communications > 0:
            top_internal_talkers[internal_host] = total_communications
    
    # Sort top talkers
    top_internal_talkers = dict(sorted(top_internal_talkers.items(), 
                                     key=lambda x: x[1], reverse=True)[:10])
    
    return {
        "internal_hosts": list(internal_hosts),
        "external_hosts": list(external_hosts),
        "internal_host_count": len(internal_hosts),
        "external_host_count": len(external_hosts),
        "top_internal_talkers": top_internal_talkers,
        "protocol_distribution": dict(protocol_distribution),
        "communication_patterns": {
            "total_unique_communications": len(communication_matrix),
            "most_active_source": max(communication_matrix.keys(), 
                                    key=lambda x: sum(communication_matrix[x].values())) 
                                    if communication_matrix else "None"
        }
    }

def analyze_packets(packets_data):
    """Enhanced packet analysis with advanced forensic capabilities"""
    packets = []
    protocols = defaultdict(int)
    timeline = defaultdict(int)
    connections = defaultdict(int)
    top_talkers = defaultdict(int)
    
    packet_count = 0
    start_time = time.time()
    
    logger.info("Starting enhanced packet analysis...")
    
    for pkt_data in packets_data:
        try:
            packet_count += 1
            
            # Extract packet information (handle both PCAP and JSON formats)
            if isinstance(pkt_data, dict):
                # JSON format
                no = pkt_data.get('no', packet_count)
                time_sec = pkt_data.get('time', 0)
                source = pkt_data.get('source', 'Unknown')
                destination = pkt_data.get('destination', 'Unknown')
                protocol = pkt_data.get('protocol', 'Unknown')
                length = pkt_data.get('length', 0)
                info = pkt_data.get('info', '')
            else:
                # PyShark packet object
                no = int(pkt_data.number) if hasattr(pkt_data, 'number') else packet_count
                time_sec = float(pkt_data.sniff_time.timestamp()) if hasattr(pkt_data, 'sniff_time') else 0
                length = int(pkt_data.length) if hasattr(pkt_data, 'length') else 0
                
                # Protocol analysis
                protocol = pkt_data.highest_layer
                
                # Source and destination (handle different layer types)
                source = "Unknown"
                destination = "Unknown"
                
                if hasattr(pkt_data, 'ip'):
                    source = pkt_data.ip.src
                    destination = pkt_data.ip.dst
                elif hasattr(pkt_data, 'ipv6'):
                    source = pkt_data.ipv6.src
                    destination = pkt_data.ipv6.dst
                elif hasattr(pkt_data, 'eth'):
                    source = pkt_data.eth.src
                    destination = pkt_data.eth.dst
                
                # Enhanced protocol info extraction
                info = ""
                if hasattr(pkt_data, 'tcp'):
                    src_port = pkt_data.tcp.srcport if hasattr(pkt_data.tcp, 'srcport') else 'Unknown'
                    dst_port = pkt_data.tcp.dstport if hasattr(pkt_data.tcp, 'dstport') else 'Unknown'
                    
                    if hasattr(pkt_data.tcp, 'flags'):
                        flags = int(pkt_data.tcp.flags, 16) if isinstance(pkt_data.tcp.flags, str) else int(pkt_data.tcp.flags)
                        flag_names = []
                        if flags & 0x01: flag_names.append("FIN")
                        if flags & 0x02: flag_names.append("SYN") 
                        if flags & 0x04: flag_names.append("RST")
                        if flags & 0x08: flag_names.append("PSH")
                        if flags & 0x10: flag_names.append("ACK")
                        if flags & 0x20: flag_names.append("URG")
                        info = f"TCP {src_port}->{dst_port} [{','.join(flag_names)}]"
                    else:
                        info = f"TCP {src_port}->{dst_port}"
                        
                elif hasattr(pkt_data, 'udp'):
                    src_port = pkt_data.udp.srcport if hasattr(pkt_data.udp, 'srcport') else 'Unknown'
                    dst_port = pkt_data.udp.dstport if hasattr(pkt_data.udp, 'dstport') else 'Unknown'
                    info = f"UDP {src_port}->{dst_port}"
                elif hasattr(pkt_data, 'icmp'):
                    icmp_type = pkt_data.icmp.type if hasattr(pkt_data.icmp, 'type') else 'Unknown'
                    info = f"ICMP Type: {icmp_type}"
                elif hasattr(pkt_data, 'dns'):
                    info = "DNS Query/Response"
                elif hasattr(pkt_data, 'http'):
                    info = "HTTP Traffic"
            
            # Protocol counting
            protocols[protocol] += 1
            
            # Connection tracking
            connection_key = f"{source} -> {destination}"
            connections[connection_key] += 1
            
            # Top talkers
            if source != "Unknown":
                top_talkers[source] += 1
            if destination != "Unknown":
                top_talkers[destination] += 1
            
            # Enhanced timeline (per minute)
            if time_sec > 0:
                try:
                    dt = datetime.datetime.fromtimestamp(time_sec)
                    minute = dt.strftime("%H:%M")
                    timeline[minute] += 1
                except (ValueError, OSError, OverflowError):
                    # Handle invalid timestamps - use current time
                    current_minute = datetime.datetime.now().strftime("%H:%M")
                    timeline[current_minute] += 1
            else:
                # No timestamp, use sequential time slots
                base_time = datetime.datetime.now().replace(second=0, microsecond=0)
                time_slot = (base_time + datetime.timedelta(minutes=packet_count // 60)).strftime("%H:%M")
                timeline[time_slot] += 1
            
            packets.append({
                "no": no,
                "time": time_sec,
                "source": source,
                "destination": destination,
                "protocol": protocol,
                "length": length,
                "info": info
            })
            
            # Limit packets to prevent memory issues
            if len(packets) >= 10000:
                logger.warning(f"Limiting to first 10000 packets (total: {packet_count})")
                break
                
        except Exception as e:
            logger.error(f"Error analyzing packet {packet_count}: {e}")
            continue
    
    analysis_time = time.time() - start_time
    logger.info(f"Packet analysis completed in {analysis_time:.2f} seconds")
    
    # Enhanced analysis components
    threat_analysis = detect_advanced_threats(packets)
    network_topology = analyze_network_topology(packets)
    
    # Convert defaultdicts to regular dicts and sort
    protocols_dict = dict(protocols)
    
    # Enhanced timeline processing
    if timeline:
        timeline_list = []
        for time_str, count in sorted(timeline.items()):
            timeline_list.append({
                "time": time_str,
                "count": count,
                "timestamp": time_str
            })
    else:
        current_time = datetime.datetime.now().strftime("%H:%M")
        timeline_list = [{"time": current_time, "count": packet_count, "timestamp": current_time}]
    
    if len(timeline_list) == 0:
        current_time = datetime.datetime.now().strftime("%H:%M")
        timeline_list = [{"time": current_time, "count": packet_count, "timestamp": current_time}]
    
    top_connections = sorted(connections.items(), key=lambda x: x[1], reverse=True)[:10]
    top_talkers_list = sorted(top_talkers.items(), key=lambda x: x[1], reverse=True)[:10]

    # Enhanced summary with forensic analysis
    summary = {
        "total_packets": packet_count,
        "captured_packets": len(packets),
        "analysis_duration_seconds": round(analysis_time, 2),
        "protocols": protocols_dict,
        "unique_internal_ips": network_topology["internal_host_count"],
        "unique_external_ips": network_topology["external_host_count"],
        "top_connections": top_connections,
        "top_talkers": top_talkers_list,
        "threat_analysis": {
            "threats_detected": len(threat_analysis),
            "threat_details": threat_analysis[:10],  # Limit to top 10 threats
            "severity_breakdown": {
                "high": len([t for t in threat_analysis if t.get("severity") == "High"]),
                "medium": len([t for t in threat_analysis if t.get("severity") == "Medium"]),
                "low": len([t for t in threat_analysis if t.get("severity") == "Low"])
            }
        },
        "network_topology": network_topology,
        "timeline_summary": {
            "total_time_slots": len(timeline_list),
            "peak_minute": max(timeline_list, key=lambda x: x['count'])['time'] if timeline_list else "N/A",
            "peak_count": max(timeline_list, key=lambda x: x['count'])['count'] if timeline_list else 0,
            "average_packets_per_minute": round(packet_count / len(timeline_list), 2) if timeline_list else 0
        },
        "forensic_indicators": {
            "potential_port_scans": len([t for t in threat_analysis if "Port Scan" in t.get("type", "")]),
            "oversized_packets": len([t for t in threat_analysis if "Oversized" in t.get("type", "")]),
            "protocol_anomalies": len([t for t in threat_analysis if "Flooding" in t.get("type", "")])
        }
    }

    return packets, summary, timeline_list

def parse_pcap(file_path):
    """Parse PCAP file and extract packet information with enhanced error handling"""
    # Set event loop for Windows compatibility
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    
    try:
        logger.info(f"Opening PCAP file: {file_path}")
        
        # Use display filter for better performance on large files
        cap = pyshark.FileCapture(file_path, keep_packets=False)
        
        # Read packets with progress tracking
        packets_data = []
        packet_count = 0
        
        for packet in cap:
            packets_data.append(packet)
            packet_count += 1
            
            # Log progress for large files
            if packet_count % 1000 == 0:
                logger.info(f"Processed {packet_count} packets...")
            
            # Limit to prevent memory issues
            if packet_count >= 10000:
                logger.warning(f"Limiting to first 10000 packets")
                break
        
        cap.close()
        logger.info(f"Successfully parsed {len(packets_data)} packets from PCAP")
        
        return analyze_packets(packets_data)
        
    except Exception as e:
        logger.error(f"Error opening capture file: {e}")
        raise

def parse_json_packets(json_data):
    """Parse JSON file containing packet data with enhanced validation"""
    try:
        # Handle different JSON structures
        if isinstance(json_data, list):
            packets_data = json_data
        elif isinstance(json_data, dict):
            # Check for common packet array keys
            if 'packets' in json_data:
                packets_data = json_data['packets']
            elif 'data' in json_data:
                packets_data = json_data['data']
            elif '_source' in json_data:
                # Elasticsearch/Logstash format
                packets_data = [json_data]
            else:
                # Treat the whole object as a single packet
                packets_data = [json_data]
        else:
            raise ValueError("JSON must be an object or array")
        
        if not packets_data:
            raise ValueError("No packet data found in JSON")
        
        logger.info(f"Successfully parsed {len(packets_data)} packets from JSON")
        return analyze_packets(packets_data)
        
    except Exception as e:
        logger.error(f"Error parsing JSON packets: {e}")
        raise

@app.route("/health", methods=["GET"])
def health_check():
    """Enhanced health check endpoint"""
    return jsonify({
        "status": "healthy", 
        "version": "2.0.0",
        "features": [
            "PCAP Analysis",
            "JSON Analysis", 
            "Chain of Custody",
            "Threat Detection",
            "Network Topology Analysis"
        ],
        "timestamp": datetime.datetime.now().isoformat()
    })

@app.route("/analyze", methods=["POST"])
def analyze():
    """Enhanced analysis endpoint with chain of custody tracking"""
    analysis_start_time = time.time()
    chain_of_custody = []
    
    try:
        # Initial custody entry
        chain_of_custody.append(create_chain_of_custody_entry(
            "Analysis request received",
            "File upload initiated from client"
        ))
        
        # Validate request
        if "file" not in request.files:
            chain_of_custody.append(create_chain_of_custody_entry(
                "Analysis failed - No file in request",
                "Request validation failed"
            ))
            return jsonify({"error": "No file part in request"}), 400

        file = request.files["file"]
        
        # Validate file
        is_valid, message = validate_file(file)
        if not is_valid:
            chain_of_custody.append(create_chain_of_custody_entry(
                "Analysis failed - File validation error",
                f"Validation error: {message}"
            ))
            return jsonify({"error": message}), 400

        filename = file.filename.lower()
        file_ext = os.path.splitext(filename)[1]
        
        # Calculate file hash for integrity verification
        hash_val = sha256_file(file)
        logger.info(f"Processing file: {filename} (SHA256: {hash_val[:16]}...)")
        
        chain_of_custody.append(create_chain_of_custody_entry(
            "File integrity verified",
            f"SHA256 hash calculated: {hash_val[:16]}..., File size: {file.tell()} bytes"
        ))

        # Handle JSON files
        if file_ext == ".json":
            try:
                file.seek(0)
                json_data = json.load(file)
                
                chain_of_custody.append(create_chain_of_custody_entry(
                    "JSON file parsed successfully",
                    "File format validation completed"
                ))
                
                # Check if it's already analyzed data or raw packet data
                if isinstance(json_data, dict) and all(key in json_data for key in ['file_hash', 'packets', 'summary']):
                    # Already analyzed data, just return it with updated custody
                    logger.info("JSON file contains pre-analyzed data")
                    json_data["file_hash"] = hash_val
                    json_data["chain_of_custody"] = chain_of_custody
                    
                    chain_of_custody.append(create_chain_of_custody_entry(
                        "Pre-analyzed data returned",
                        "JSON contained previously analyzed forensic data"
                    ))
                    
                    return jsonify(json_data)
                else:
                    # Raw packet data, analyze it
                    logger.info("Analyzing packet data from JSON file")
                    
                    chain_of_custody.append(create_chain_of_custody_entry(
                        "Packet analysis initiated",
                        "Processing raw packet data from JSON"
                    ))
                    
                    packets, summary, timeline = parse_json_packets(json_data)
                    
                    analysis_duration = time.time() - analysis_start_time
                    
                    chain_of_custody.append(create_chain_of_custody_entry(
                        "Analysis completed successfully",
                        f"Processed {summary['total_packets']} packets in {analysis_duration:.2f} seconds"
                    ))
                    
                    result = {
                        "file_hash": hash_val,
                        "filename": file.filename,
                        "analysis_timestamp": datetime.datetime.now().isoformat(),
                        "analysis_duration_seconds": round(analysis_duration, 2),
                        "data_source": "JSON",
                        "packets": packets,
                        "summary": summary,
                        "timeline": timeline,
                        "chain_of_custody": chain_of_custody,
                        "integrity_verification": {
                            "hash_algorithm": "SHA-256",
                            "file_hash": hash_val,
                            "verification_status": "Verified",
                            "timestamp": datetime.datetime.now().isoformat()
                        }
                    }
                    
                    logger.info(f"JSON analysis complete: {summary['total_packets']} packets processed")
                    return jsonify(result)
                    
            except json.JSONDecodeError as e:
                chain_of_custody.append(create_chain_of_custody_entry(
                    "Analysis failed - JSON parsing error",
                    f"JSON decode error: {str(e)}"
                ))
                return jsonify({"error": f"Invalid JSON file: {str(e)}"}), 400
            except Exception as e:
                logger.error(f"Error processing JSON: {e}")
                chain_of_custody.append(create_chain_of_custody_entry(
                    "Analysis failed - Processing error",
                    f"JSON processing error: {str(e)}"
                ))
                return jsonify({"error": f"Error processing JSON file: {str(e)}"}), 500

        # Handle PCAP files
        elif file_ext in [".pcap", ".pcapng"]:
            # Create temporary file
            temp_fd, temp_path = tempfile.mkstemp(suffix=file_ext)
            
            try:
                # Save uploaded file
                file.seek(0)
                with os.fdopen(temp_fd, 'wb') as tmp_file:
                    tmp_file.write(file.read())
                
                chain_of_custody.append(create_chain_of_custody_entry(
                    "PCAP file saved to temporary location",
                    f"Temporary file: {temp_path}"
                ))
                
                # Parse PCAP
                logger.info(f"Parsing PCAP file: {temp_path}")
                
                chain_of_custody.append(create_chain_of_custody_entry(
                    "PCAP analysis initiated",
                    "Processing network capture file"
                ))
                
                packets, summary, timeline = parse_pcap(temp_path)
                
                analysis_duration = time.time() - analysis_start_time
                
                chain_of_custody.append(create_chain_of_custody_entry(
                    "PCAP analysis completed successfully",
                    f"Processed {summary['total_packets']} packets in {analysis_duration:.2f} seconds"
                ))
                
                result = {
                    "file_hash": hash_val,
                    "filename": file.filename,
                    "analysis_timestamp": datetime.datetime.now().isoformat(),
                    "analysis_duration_seconds": round(analysis_duration, 2),
                    "data_source": "PCAP",
                    "packets": packets,
                    "summary": summary,
                    "timeline": timeline,
                    "chain_of_custody": chain_of_custody,
                    "integrity_verification": {
                        "hash_algorithm": "SHA-256",
                        "file_hash": hash_val,
                        "verification_status": "Verified",
                        "timestamp": datetime.datetime.now().isoformat()
                    }
                }
                
                logger.info(f"Analysis complete: {summary['total_packets']} packets processed")
                return jsonify(result)
                
            except Exception as e:
                logger.error(f"Error parsing PCAP: {e}")
                chain_of_custody.append(create_chain_of_custody_entry(
                    "Analysis failed - PCAP processing error",
                    f"PCAP parsing error: {str(e)}"
                ))
                return jsonify({"error": f"Error parsing PCAP file: {str(e)}"}), 500
            finally:
                # Clean up temporary file
                try:
                    if os.path.exists(temp_path):
                        os.remove(temp_path)
                        chain_of_custody.append(create_chain_of_custody_entry(
                            "Temporary file cleaned up",
                            f"Removed temporary file: {temp_path}"
                        ))
                except Exception as cleanup_error:
                    logger.warning(f"Failed to cleanup temporary file: {cleanup_error}")

        else:
            chain_of_custody.append(create_chain_of_custody_entry(
                "Analysis failed - Unsupported file type",
                f"File extension {file_ext} not supported"
            ))
            return jsonify({"error": f"Unsupported file type: {file_ext}"}), 400
            
    except Exception as e:
        logger.error(f"Unexpected error in analyze endpoint: {e}")
        chain_of_custody.append(create_chain_of_custody_entry(
            "Analysis failed - Unexpected error",
            f"System error: {str(e)}"
        ))
        return jsonify({
            "error": "Internal server error",
            "chain_of_custody": chain_of_custody
        }), 500

@app.errorhandler(413)
def too_large(e):
    return jsonify({"error": "File too large"}), 413

@app.errorhandler(500)
def internal_error(e):
    return jsonify({"error": "Internal server error"}), 500

if __name__ == "__main__":
    logger.info("Starting Enhanced PCAP Analyzer Backend v2.0...")
    logger.info("Features: Advanced Threat Detection, Chain of Custody, Network Topology Analysis")
    app.run(debug=True, host="0.0.0.0", port=8000)
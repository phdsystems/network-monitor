#include "packet_analyzer.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <epan/prefs.h>
#include <epan/column.h>
#include <epan/print.h>
#include <epan/timestamp.h>
#include <epan/addr_resolv.h>
#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>
#include <wiretap/wtap.h>

PacketAnalyzer::PacketAnalyzer() 
    : pcap_handle(nullptr), capturing(false), initialized(false), 
      edt(nullptr), wth(nullptr) {
    wtap_rec_init(&rec);
}

PacketAnalyzer::~PacketAnalyzer() {
    cleanup();
    wtap_rec_cleanup(&rec);
}

bool PacketAnalyzer::initialize() {
    if (initialized) return true;
    
    // Initialize Wireshark libraries
    ws_init_version_info("NetworkMonitor", nullptr, nullptr, nullptr);
    
    // Initialize privileges
    init_process_policies();
    relinquish_special_privs_perm();
    
    // Initialize wiretap
    wtap_init(FALSE);
    
    // Initialize epan
    epan_init(nullptr, nullptr, TRUE);
    
    // Set timestamp format
    timestamp_set_type(TS_RELATIVE);
    timestamp_set_seconds_type(TS_SECONDS_DEFAULT);
    
    // Load preferences
    prefs_register_modules();
    prefs_apply_all();
    
    // Initialize dissectors
    proto_init(nullptr, nullptr);
    
    initialized = true;
    return true;
}

void PacketAnalyzer::cleanup() {
    if (capturing) {
        stopCapture();
    }
    
    if (edt) {
        epan_dissect_free(edt);
        edt = nullptr;
    }
    
    if (wth) {
        wtap_close(wth);
        wth = nullptr;
    }
    
    if (initialized) {
        proto_cleanup();
        epan_cleanup();
        wtap_cleanup();
        initialized = false;
    }
}

bool PacketAnalyzer::startCapture(const std::string& interface, const std::string& filter) {
    if (capturing) return false;
    
    char errbuf[PCAP_ERRBUF_SIZE];
    
    // Open the capture device
    pcap_handle = pcap_open_live(interface.c_str(), 65536, 1, 1000, errbuf);
    if (!pcap_handle) {
        std::cerr << "Failed to open interface: " << errbuf << std::endl;
        return false;
    }
    
    // Apply capture filter if provided
    if (!filter.empty()) {
        if (!applyCaptureFilter(filter)) {
            pcap_close(pcap_handle);
            pcap_handle = nullptr;
            return false;
        }
    }
    
    capturing = true;
    return true;
}

void PacketAnalyzer::stopCapture() {
    if (pcap_handle) {
        pcap_close(pcap_handle);
        pcap_handle = nullptr;
    }
    capturing = false;
}

PacketInfo PacketAnalyzer::analyzePacket(const uint8_t* data, size_t length, double timestamp) {
    PacketInfo info;
    info.timestamp = timestamp;
    info.length = length;
    info.number = packet_buffer.size() + 1;
    
    if (!initialized) {
        info.protocol = "Unknown";
        info.info = "Analyzer not initialized";
        return info;
    }
    
    // Create a temporary wtap record
    wtap_rec temp_rec;
    wtap_rec_init(&temp_rec);
    temp_rec.rec_type = REC_TYPE_PACKET;
    temp_rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
    temp_rec.ts.secs = (time_t)timestamp;
    temp_rec.ts.nsecs = (int)((timestamp - temp_rec.ts.secs) * 1e9);
    temp_rec.rec_header.packet_header.caplen = length;
    temp_rec.rec_header.packet_header.len = length;
    
    // Create frame data
    frame_data fdata;
    frame_data_init(&fdata, info.number, &temp_rec, 0, 0);
    
    // Create epan dissection
    epan_dissect_t* local_edt = epan_dissect_new(nullptr, TRUE, TRUE);
    
    // Run dissection
    epan_dissect_run(local_edt, 0, &temp_rec, 
                     tvb_new_real_data(data, length, length),
                     &fdata, nullptr);
    
    // Extract protocol information
    if (local_edt->tree) {
        extractProtocolTree(local_edt, info);
    }
    
    // Get column information
    col_item_t* col_item = nullptr;
    
    // Extract source and destination
    if (local_edt->pi.src.data) {
        char addr_str[256];
        address_to_str_buf(&local_edt->pi.src, addr_str, sizeof(addr_str));
        info.source = addr_str;
    }
    
    if (local_edt->pi.dst.data) {
        char addr_str[256];
        address_to_str_buf(&local_edt->pi.dst, addr_str, sizeof(addr_str));
        info.destination = addr_str;
    }
    
    // Get protocol name
    const char* proto_name = proto_get_protocol_name(local_edt->pi.current_proto);
    if (proto_name) {
        info.protocol = proto_name;
    }
    
    // Extract expert info if available
    if (local_edt->pi.expert_info) {
        info.expert_info = "Expert Info Available";
    }
    
    // Store packet info
    packet_buffer.push_back(info);
    if (packet_buffer.size() > 10000) {
        packet_buffer.erase(packet_buffer.begin());
    }
    
    // Cleanup
    epan_dissect_free(local_edt);
    wtap_rec_cleanup(&temp_rec);
    frame_data_destroy(&fdata);
    
    return info;
}

void PacketAnalyzer::extractProtocolTree(epan_dissect_t* edt, PacketInfo& info) {
    if (!edt || !edt->tree) return;
    
    // Walk through the protocol tree
    proto_tree* tree = edt->tree;
    proto_node* node = tree->first_child;
    
    while (node) {
        field_info* fi = PNODE_FINFO(node);
        if (fi && fi->hfinfo) {
            // Get protocol/field name
            const char* name = fi->hfinfo->name;
            const char* abbrev = fi->hfinfo->abbrev;
            
            if (name && abbrev) {
                // Store layer information
                char value_str[256];
                if (fi->rep && fi->rep->representation) {
                    info.layers[abbrev] = fi->rep->representation;
                } else if (fi->value.ftype && fi->value.ftype->val_to_string_repr) {
                    fi->value.ftype->val_to_string_repr(nullptr, &fi->value, FTREPR_DISPLAY, value_str, sizeof(value_str));
                    info.layers[abbrev] = value_str;
                }
                
                // Track protocols in frame
                if (fi->hfinfo->type == FT_PROTOCOL) {
                    info.protocols_in_frame.push_back(name);
                }
            }
        }
        
        // Process children
        if (node->first_child) {
            node = node->first_child;
        } else if (node->next) {
            node = node->next;
        } else {
            // Go back up the tree
            while (node && !node->next) {
                node = node->parent;
            }
            if (node) node = node->next;
        }
    }
}

std::vector<PacketInfo> PacketAnalyzer::getRecentPackets(size_t count) {
    size_t start = packet_buffer.size() > count ? packet_buffer.size() - count : 0;
    return std::vector<PacketInfo>(packet_buffer.begin() + start, packet_buffer.end());
}

bool PacketAnalyzer::applyCaptureFilter(const std::string& filter) {
    if (!pcap_handle) return false;
    
    struct bpf_program fp;
    if (pcap_compile(pcap_handle, &fp, filter.c_str(), 0, PCAP_NETMASK_UNKNOWN) == -1) {
        std::cerr << "Failed to compile filter: " << pcap_geterr(pcap_handle) << std::endl;
        return false;
    }
    
    if (pcap_setfilter(pcap_handle, &fp) == -1) {
        std::cerr << "Failed to apply filter: " << pcap_geterr(pcap_handle) << std::endl;
        pcap_freecode(&fp);
        return false;
    }
    
    pcap_freecode(&fp);
    return true;
}

bool PacketAnalyzer::applyDisplayFilter(const std::string& filter) {
    // This would compile and apply a Wireshark display filter
    // Implementation depends on specific requirements
    return true;
}

std::string PacketAnalyzer::followTcpStream(uint32_t stream_index) {
    std::stringstream result;
    
    for (const auto& packet : packet_buffer) {
        auto it = packet.layers.find("tcp.stream");
        if (it != packet.layers.end() && std::stoul(it->second) == stream_index) {
            result << "Packet #" << packet.number << ": ";
            result << packet.source << " -> " << packet.destination;
            result << " (" << packet.length << " bytes)\n";
            
            // Extract payload if available
            auto payload = packet.layers.find("tcp.payload");
            if (payload != packet.layers.end()) {
                result << "Payload: " << payload->second << "\n";
            }
            result << "\n";
        }
    }
    
    return result.str();
}

std::unordered_map<std::string, uint64_t> PacketAnalyzer::getProtocolHierarchy() {
    std::unordered_map<std::string, uint64_t> hierarchy;
    
    for (const auto& packet : packet_buffer) {
        for (const auto& protocol : packet.protocols_in_frame) {
            hierarchy[protocol] += packet.length;
        }
    }
    
    return hierarchy;
}

std::unordered_map<std::string, uint64_t> PacketAnalyzer::getEndpointStatistics() {
    std::unordered_map<std::string, uint64_t> endpoints;
    
    for (const auto& packet : packet_buffer) {
        endpoints[packet.source] += packet.length;
        endpoints[packet.destination] += packet.length;
    }
    
    return endpoints;
}
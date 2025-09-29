#ifndef PACKET_ANALYZER_H
#define PACKET_ANALYZER_H

#include <string>
#include <vector>
#include <memory>
#include <unordered_map>
#include <pcap.h>
#include <epan/packet.h>
#include <epan/epan.h>
#include <epan/proto.h>
#include <epan/packet_info.h>
#include <epan/frame_data.h>
#include <epan/epan_dissect.h>
#include <wiretap/wtap.h>

struct PacketInfo {
    uint32_t number;
    double timestamp;
    std::string source;
    std::string destination;
    std::string protocol;
    uint32_t length;
    std::string info;
    std::unordered_map<std::string, std::string> layers;
    std::vector<std::string> protocols_in_frame;
    
    // Advanced Wireshark features
    std::string stream_index;
    std::string expert_info;
    std::vector<std::string> display_filters_matched;
};

class PacketAnalyzer {
public:
    PacketAnalyzer();
    ~PacketAnalyzer();
    
    // Initialize Wireshark's epan library
    bool initialize();
    void cleanup();
    
    // Live capture
    bool startCapture(const std::string& interface, const std::string& filter = "");
    void stopCapture();
    bool isCapturing() const { return capturing; }
    
    // File operations
    bool openPcapFile(const std::string& filename);
    bool savePcapFile(const std::string& filename);
    
    // Packet analysis
    PacketInfo analyzePacket(const uint8_t* data, size_t length, double timestamp);
    std::vector<PacketInfo> getRecentPackets(size_t count = 100);
    
    // Advanced Wireshark features
    std::string followTcpStream(uint32_t stream_index);
    std::string followHttpStream(uint32_t stream_index);
    std::unordered_map<std::string, uint64_t> getProtocolHierarchy();
    std::vector<std::string> getConversations();
    std::string getExpertInfo(uint32_t packet_number);
    
    // Filtering
    bool applyDisplayFilter(const std::string& filter);
    bool applyCaptureFilter(const std::string& filter);
    
    // Statistics
    std::unordered_map<std::string, double> getIOGraph();
    std::unordered_map<std::string, uint64_t> getEndpointStatistics();
    
private:
    pcap_t* pcap_handle;
    bool capturing;
    bool initialized;
    
    epan_dissect_t* edt;
    wtap* wth;
    wtap_rec rec;
    
    std::vector<PacketInfo> packet_buffer;
    
    void processPacket(const struct pcap_pkthdr* header, const uint8_t* data);
    void initializeWiresharkLibs();
    void extractProtocolTree(epan_dissect_t* edt, PacketInfo& info);
};
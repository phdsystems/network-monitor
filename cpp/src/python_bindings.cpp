#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <pybind11/functional.h>
#include "packet_analyzer.h"

namespace py = pybind11;

PYBIND11_MODULE(wireshark_core, m) {
    m.doc() = "Wireshark C++ core library Python bindings";
    
    // PacketInfo structure
    py::class_<PacketInfo>(m, "PacketInfo")
        .def(py::init<>())
        .def_readwrite("number", &PacketInfo::number)
        .def_readwrite("timestamp", &PacketInfo::timestamp)
        .def_readwrite("source", &PacketInfo::source)
        .def_readwrite("destination", &PacketInfo::destination)
        .def_readwrite("protocol", &PacketInfo::protocol)
        .def_readwrite("length", &PacketInfo::length)
        .def_readwrite("info", &PacketInfo::info)
        .def_readwrite("layers", &PacketInfo::layers)
        .def_readwrite("protocols_in_frame", &PacketInfo::protocols_in_frame)
        .def_readwrite("stream_index", &PacketInfo::stream_index)
        .def_readwrite("expert_info", &PacketInfo::expert_info)
        .def_readwrite("display_filters_matched", &PacketInfo::display_filters_matched)
        .def("__repr__", [](const PacketInfo& p) {
            return "<PacketInfo #" + std::to_string(p.number) + 
                   " " + p.protocol + " " + p.source + " -> " + p.destination + ">";
        });
    
    // PacketAnalyzer class
    py::class_<PacketAnalyzer>(m, "PacketAnalyzer")
        .def(py::init<>())
        .def("initialize", &PacketAnalyzer::initialize,
             "Initialize Wireshark's epan library")
        .def("cleanup", &PacketAnalyzer::cleanup,
             "Clean up resources")
        .def("start_capture", &PacketAnalyzer::startCapture,
             py::arg("interface"), py::arg("filter") = "",
             "Start packet capture on specified interface")
        .def("stop_capture", &PacketAnalyzer::stopCapture,
             "Stop packet capture")
        .def("is_capturing", &PacketAnalyzer::isCapturing,
             "Check if currently capturing")
        .def("open_pcap_file", &PacketAnalyzer::openPcapFile,
             py::arg("filename"),
             "Open a pcap file for analysis")
        .def("save_pcap_file", &PacketAnalyzer::savePcapFile,
             py::arg("filename"),
             "Save captured packets to pcap file")
        .def("analyze_packet", [](PacketAnalyzer& self, py::bytes data, double timestamp) {
             std::string str = data;
             return self.analyzePacket(
                 reinterpret_cast<const uint8_t*>(str.data()),
                 str.size(),
                 timestamp
             );
         }, py::arg("data"), py::arg("timestamp"),
            "Analyze a single packet")
        .def("get_recent_packets", &PacketAnalyzer::getRecentPackets,
             py::arg("count") = 100,
             "Get recent analyzed packets")
        .def("follow_tcp_stream", &PacketAnalyzer::followTcpStream,
             py::arg("stream_index"),
             "Follow a TCP stream")
        .def("follow_http_stream", &PacketAnalyzer::followHttpStream,
             py::arg("stream_index"),
             "Follow an HTTP stream")
        .def("get_protocol_hierarchy", &PacketAnalyzer::getProtocolHierarchy,
             "Get protocol hierarchy statistics")
        .def("get_conversations", &PacketAnalyzer::getConversations,
             "Get network conversations")
        .def("get_expert_info", &PacketAnalyzer::getExpertInfo,
             py::arg("packet_number"),
             "Get expert analysis info for a packet")
        .def("apply_display_filter", &PacketAnalyzer::applyDisplayFilter,
             py::arg("filter"),
             "Apply Wireshark display filter")
        .def("apply_capture_filter", &PacketAnalyzer::applyCaptureFilter,
             py::arg("filter"),
             "Apply pcap capture filter")
        .def("get_io_graph", &PacketAnalyzer::getIOGraph,
             "Get IO graph data")
        .def("get_endpoint_statistics", &PacketAnalyzer::getEndpointStatistics,
             "Get endpoint statistics");
    
    // Module-level functions
    m.def("version", []() { 
        return "1.0.0"; 
    }, "Get module version");
    
    m.def("supported_protocols", []() {
        std::vector<std::string> protocols;
        // This would query Wireshark for all supported protocols
        protocols.push_back("TCP");
        protocols.push_back("UDP");
        protocols.push_back("HTTP");
        protocols.push_back("HTTPS");
        protocols.push_back("DNS");
        protocols.push_back("TLS");
        protocols.push_back("QUIC");
        return protocols;
    }, "Get list of supported protocols");
}
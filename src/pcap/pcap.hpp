#pragma once
#include <cstring>
#include "../crypto/session.hpp"
#include "../crypto/xorProtoFields.hpp"
#include "../data/agent.hpp"
#include "../data/base.hpp"
#include "../data/disc.hpp"
#include "../data/engine.hpp"
#include "../kcp/kcp.hpp"
#include "../kcp/messageHeader.hpp"
#include "../serialization/datamine.hpp"
#include "../serialization/packets.hpp"
#include "../serialization/proto.hpp"
#include "../util/debug.hpp"
#include "glaze/glaze.hpp"// IWYU pragma: keep
#include "google/protobuf/unknown_field_set.h"
#include "observer.hpp"
#include <fstream>
#include <memory>
#include <optional>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/UdpLayer.h>
#ifdef _WIN32
#include "pktmonDevice.hpp"
#else
#include <pcapplusplus/PcapFilter.h>
#include <pcapplusplus/PcapLiveDevice.h>
#include <pcapplusplus/PcapLiveDeviceList.h>
#endif
#include <ranges>
#include <thread>
#include "../data/base.hpp"
#include "../data/exportSettings.hpp"
#include <filesystem>
#include "util/proto.hpp"
namespace pcap_json {
    struct PacketJson {
        serialization::Direction direction;
        int64_t timestamp;
        std::string data;
    };
    struct SessionJson {
        std::optional<uint64_t> serverRandKey;
        std::optional<uint64_t> clientRandKey;
        std::optional<uint64_t> sessionKey;
        std::optional<uint64_t> initialSeed;
        bool sessionPadReady = false;
        std::string sessionPad; // hex, empty if !sessionPadReady
    };
    struct PacketListJson {
        std::vector<PacketJson> packets;
        SessionJson session;
    };
}
namespace {
	inline std::string hexEncode(std::span<const uint8_t> data) {
		static constexpr char d[] = "0123456789abcdef";
		std::string out(data.size() * 2, '\0');
		for (size_t i = 0; i < data.size(); ++i) {
			out[i*2]   = d[data[i] >> 4];
			out[i*2+1] = d[data[i] & 0x0F];
		}
		return out;
	}
	inline std::vector<uint8_t> hexDecode(std::string_view hex) {
		auto nib = [](char c) -> uint8_t {
			if (c >= '0' && c <= '9') return c - '0';
			if (c >= 'a' && c <= 'f') return c - 'a' + 10;
			if (c >= 'A' && c <= 'F') return c - 'A' + 10;
			return 0;
		};
		std::vector<uint8_t> out(hex.size() / 2);
		for (size_t i = 0; i + 1 < hex.size(); i += 2)
			out[i/2] = (nib(hex[i]) << 4) | nib(hex[i+1]);
		return out;
	}
	struct PacketJson     { serialization::Direction direction; int64_t timestamp; std::string data; };
	struct PacketListJson { std::vector<PacketJson> packets; };
}
struct Pcap {
	serialization::PacketList capturedPackets;
	std::vector<std::shared_ptr<google::protobuf::UnknownFieldSet>> parsedPackets;
	std::vector<data::DiscInfo> discs;
	std::vector<data::WeaponInfo> engines;
	std::vector<data::AgentInfo> agents;
	data::BaseTracker baseTracker{};
	const data::ExportSettings *exportSettings = nullptr;
	crypto::Session session{};
	bool sessionFromFile = false; // true → сбросить при следующем listen()

	KCP::KCP kcp{};
	squi::VoidObservable onEventUpdate{};

#ifdef _WIN32
	std::unique_ptr<pcap::PktMonDevice> device;
#else
	pcpp::PcapLiveDevice *device = nullptr;
#endif
	std::jthread captureThread;

	inline void storeCapturePacketsToFile() {
		pcap_json::PacketListJson json;
		json.packets.reserve(capturedPackets.packets.size());
		for (const auto &p : capturedPackets.packets)
			json.packets.push_back({p.direction, p.timestamp, hexEncode(p.data)});

		// --- session state ---
		json.session.serverRandKey = session.serverRandKey;
		json.session.clientRandKey = session.clientRandKey;
		json.session.sessionKey    = session.sessionKey;
		json.session.initialSeed   = crypto::xorpad::initialSeed;
		json.session.sessionPadReady = session.sessionPadReady;
		if (session.sessionPadReady)
			json.session.sessionPad = hexEncode(std::span<const uint8_t>{session.sessionPad});

		std::string buffer;
		if (auto ec = glz::write_json(json, buffer)) {
			debug::log("Failed to serialize packets: {}", (int)ec);
			return;
		}
		std::ofstream file("captured_packets.json", std::ios::binary);
		if (!file) { debug::log("Failed to open file for writing."); return; }
		file.write(buffer.data(), (std::streamsize)buffer.size());
		debug::log("Captured packets stored ({} packets, sessionPadReady={})",
		           json.packets.size(), json.session.sessionPadReady);
	}

	inline void loadCapturePacketsFromFile() {
		std::ifstream file("captured_packets.json", std::ios::binary);
		if (!file) { debug::log("Failed to open file for reading."); return; }
		std::string buffer((std::istreambuf_iterator<char>(file)), {});
		pcap_json::PacketListJson json;
		if (auto ec = glz::read_json(json, buffer)) {
			debug::log("Failed to deserialize packets: {}", (int)ec);
			return;
		}

		// --- restore session BEFORE feeding packets ---
		if (json.session.initialSeed)
			crypto::xorpad::initialSeed = *json.session.initialSeed;

		session = crypto::Session{};
		session.serverRandKey = json.session.serverRandKey;
		session.clientRandKey = json.session.clientRandKey;
		session.sessionKey    = json.session.sessionKey;
		if (json.session.sessionPadReady) {
			auto padBytes = hexDecode(json.session.sessionPad);
			if (padBytes.size() == crypto::xorpad::size) {
				std::memcpy(session.sessionPad.data(), padBytes.data(), padBytes.size());
				session.sessionPadReady = true;
			} else {
				debug::log("captured: bad sessionPad size {}", padBytes.size());
			}
		}
		sessionFromFile = true; // ← вот это

		// --- reset everything that accumulates during processing ---
		kcp = KCP::KCP{};
		discs.clear();
		engines.clear();
		agents.clear();
		baseTracker = data::BaseTracker{};
		parsedPackets.clear();
		capturedPackets.packets.clear();

		for (const auto &p : json.packets)
			capturedPackets.packets.push_back({p.direction, p.timestamp, hexDecode(p.data)});

		debug::log("Captured packets loaded ({} packets, server_rand_key={}, sessionPadReady={})",
		           capturedPackets.packets.size(),
		           session.serverRandKey.has_value(),
		           session.sessionPadReady);

		for (const auto &p : capturedPackets.packets)
			processPacket(p.data, p.timestamp, p.direction);
	}

	inline void processMessageBody(std::span<const uint8_t> messageBytes, int64_t unixSeconds) {
		if (messageBytes.size() < KCP::MessageHeader::size) return;
		KCP::MessageHeader messageHeader = KCP::MessageHeader::fromBytes(messageBytes);

		auto body = messageBytes
				  | std::views::drop(KCP::MessageHeader::size + messageHeader.headLength)
				  | std::views::take(messageHeader.bodyLength);

		auto decrypted = session.decryptBody(body);

		auto &datamine = serialization::Datamine::get();

		if (!session.serverRandKey && messageHeader.commandId == datamine.cmdPlayerGetTokenScRsp) {
			try {
				session.serverRandKey = session.extractServerRandKey(std::span<const uint8_t>{decrypted});
				debug::log("dispatch: extracted server_rand_key={:016X}", *session.serverRandKey);
			} catch (const std::exception &e) {
				debug::log("dispatch: failed to extract server_rand_key: {}", e.what());
			}
			return;
		}

		if (session.serverRandKey && !session.sessionPadReady && messageHeader.bodyLength >= 32) {
			session.deriveSessionKey(body, unixSeconds);
			if (session.sessionPadReady) {
				decrypted = session.decryptBody(body);
			}
			onEventUpdate.notify();
		}

		if (decrypted.empty()) return;
		auto fields = std::make_shared<google::protobuf::UnknownFieldSet>();
		if (!fields->ParseFromArray(decrypted.data(), static_cast<int>(decrypted.size()))) {
			debug::log("Failed to parse decrypted body as protobuf for cmd {} ({} bytes)", messageHeader.commandId, decrypted.size());
			return;
		}
		crypto::xorProtoFields(*fields, serialization::Proto::get().getEntryById(messageHeader.commandId));
		debug::log("cmd {} ({} bytes):", messageHeader.commandId, decrypted.size());
		// if (messageHeader.commandId != datamine.cmdGetEquipDataScRsp &&
		//     messageHeader.commandId != datamine.cmdGetWeaponDataScRsp &&
		//     messageHeader.commandId != datamine.cmdGetAvatarDataScRsp) {
		// 	util::printUFS(*fields);
		// }
		parsedPackets.emplace_back(fields);



		
		const bool canParseBases = !exportSettings || exportSettings->exportBases;
		const bool canParseDiscs = !exportSettings || exportSettings->exportDiscs;
		const bool canParseEngines = !exportSettings || exportSettings->exportEngines;
		const bool canParseAgents = !exportSettings || exportSettings->exportAgents;

		if (canParseBases) {
			baseTracker.collectNicknames(*fields);

			if (messageHeader.commandId == 275) {
				baseTracker.parseBaseMembersPacket(*fields);
				onEventUpdate.notify();
			} else if (messageHeader.commandId == 5945) {
				baseTracker.parseBaseRequestPacket(*fields);
			} else if (messageHeader.commandId == 7835) {
				if (baseTracker.parseBaseHistoryPacket(*fields)) {
					onEventUpdate.notify();
				}
			}

		}

		if (canParseDiscs &&  messageHeader.commandId == datamine.cmdGetEquipDataScRsp) {
			// util::printUFS(*fields);
			for (int i = 0; i < fields->field_count(); ++i) {
				const auto &f = fields->field(i);
				if (f.number() != datamine.equipData.discs) continue;
				google::protobuf::UnknownFieldSet nested;
				if (nested.ParseFromString(f.length_delimited())) {
					discs.push_back(data::DiscInfo::fromUFS(nested));
				}
			}
			onEventUpdate.notify();
			debug::log("  decoded {} discs", discs.size());
			
		}

		if (canParseEngines && messageHeader.commandId == datamine.cmdGetWeaponDataScRsp) {
			// util::printUFS(*fields);
			for (int i = 0; i < fields->field_count(); ++i) {
				const auto &f = fields->field(i);
				if (f.number() != datamine.weaponData.weapons) continue;
				google::protobuf::UnknownFieldSet nested;
				if (nested.ParseFromString(f.length_delimited()))
					engines.push_back(data::WeaponInfo::fromUFS(nested));
			}
			onEventUpdate.notify();
			debug::log("  decoded {} weapons", engines.size());
		}

		if (canParseAgents && messageHeader.commandId == datamine.cmdGetAvatarDataScRsp) {
			// util::printUFS(*fields);
			for (int i = 0; i < fields->field_count(); ++i) {
				const auto &f = fields->field(i);
				if (f.number() != datamine.agentData.agents) continue;
				google::protobuf::UnknownFieldSet nested;
				if (nested.ParseFromString(f.length_delimited()))
					agents.push_back(data::AgentInfo::fromUFS(nested));
			}
			onEventUpdate.notify();
			debug::log("  decoded {} avatars", agents.size());
		}
	}

	inline void processPacket(std::span<const uint8_t> data, int64_t unixSeconds, serialization::Direction direction) {
		auto messages = kcp.receive(data, direction);
		for (auto &message: messages) {
			processMessageBody(message, unixSeconds);
		}
	}

	inline void processRawPacket(pcpp::RawPacket *rawPacket) {
		pcpp::Packet parsedPacket(rawPacket);
		auto *udpLayer = parsedPacket.getLayerOfType<pcpp::UdpLayer>();
		if (!udpLayer) return;
		if (udpLayer->getSrcPort() != 20501 && udpLayer->getDstPort() != 20501) return;

		auto data = std::span(udpLayer->getLayerPayload(), udpLayer->getLayerPayloadSize());
		if (data.empty()) return;

		bool outgoing = udpLayer->getDstPort() == 20501;
		auto direction = outgoing ? serialization::Direction::outgoing : serialization::Direction::incoming;
		processPacket(data, rawPacket->getPacketTimeStamp().tv_sec, direction);

		capturedPackets.packets.emplace_back(serialization::Packet{
			.direction = direction,
			.timestamp = rawPacket->getPacketTimeStamp().tv_sec,
			.data = std::vector<uint8_t>(data.begin(), data.end()),
		});
	}

	inline void listen() {
		if (captureThread.joinable()) return;

		// Если сессия пришла из Load — она от прошлого логина и для нового
		// захвата бесполезна (а то и вредна). Сбрасываем, чтобы login-пакеты
		// заново извлекли server_rand_key и вывели sessionPad.
		if (sessionFromFile) {
			session = crypto::Session{};
			kcp = KCP::KCP{};
			sessionFromFile = false;
			debug::log("listen: dropped replayed session, starting fresh");
		}

#ifdef _WIN32
		device = std::make_unique<pcap::PktMonDevice>();
		if (!device->open()) {
			debug::log("Failed to open PktMon device (are you running as administrator?)");
			device.reset();
			return;
		}

		if (!device->addUdpPortFilter(20501)) {
			debug::log("Failed to set PktMon capture filter, capturing all traffic");
		}

		debug::log("Capture started");

		captureThread = std::jthread([this]() {
			auto result = device->receivePackets(
				[this](const pcap::PktMonDevice::RawPacketVector &packetVec) {
					for (auto *rawPacket: packetVec) {
						processRawPacket(rawPacket);
					}
				},
				0,
				64
			);
			if (result.status != pcap::PktMonDevice::ReceiveResult::Status::completed) {
				debug::log("Capture stopped: {} (code {})", result.error, result.errorCode);
			}
		});
#else
		device = pcpp::PcapLiveDeviceList::getInstance().getDeviceByName("any");
		if (!device) {
			debug::log("Failed to find a capture device (are you running as root or with CAP_NET_RAW?)");
			return;
		}
		pcpp::PcapLiveDevice::DeviceConfiguration config{
			pcpp::PcapLiveDevice::DeviceMode::Normal,
		};
		if (!device->open(config)) {
			debug::log("Failed to open capture device (are you running as root or with CAP_NET_RAW?)");
			device = nullptr;
			return;
		}
		pcpp::PortFilter portFilter(20501, pcpp::SRC_OR_DST);
		pcpp::ProtoFilter protoFilter(pcpp::UDP);
		pcpp::AndFilter filter;
		filter.addFilter(&portFilter);
		filter.addFilter(&protoFilter);
		if (!device->setFilter(filter)) {
			debug::log("Failed to set capture filter, capturing all traffic");
		}

		debug::log("Capture started");

		captureThread = std::jthread([this]() {
			device->startCapture(
				[this](pcpp::RawPacket *rawPacket, pcpp::PcapLiveDevice *, void *) {
					processRawPacket(rawPacket);
				},
				nullptr
			);
		});
#endif
	}

	inline void stop() {
#ifdef _WIN32
		if (!device || !device->isOpened()) return;
		device->stopReceive();
#else
		if (!device || !device->isOpened()) return;
		device->stopCapture();
#endif
		if (captureThread.joinable()) {
			captureThread.join();
		}
#ifdef _WIN32
		device->close();
		device.reset();
#else
		device->close();
		device = nullptr;
#endif
		debug::log("Capture stopped");
		storeCapturePacketsToFile(); // сохраняем пакеты + сессию для реплея

		if (!exportSettings || exportSettings->exportBases) {
			auto baseReport = baseTracker.buildReport();
			std::string baseJson;
			if (!glz::write<glz::opts{.prettify = true}>(baseReport, baseJson)) {
				std::ofstream bf("all_bases_report.json", std::ios::binary);
				bf << baseJson;
				debug::log("Bases report stored to all_bases_report.json ({} bases)", baseReport.bases.size());
			}
		}

	}
};

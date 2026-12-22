#include <catch2/catch.hpp>

#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

#include "../../src/virtualfiles/smb/smb_packet.h"
#include "../../src/virtualfiles/smb.h"
#include "../../src/exceptions.h"
#include "../../src/properties.h"

using namespace pcapfs;

namespace {
    // Minimal SmbContext for parser tests: a concrete SmbFile stand-in carrying the
    // src/dst IP and port properties that SmbContext reads when it is constructed
    // (determineClientIP + ServerEndpoint).
    smb::SmbContextPtr makeContext() {
        auto file = std::make_shared<SmbFile>();
        file->setProperty(prop::srcIP, "10.0.0.1");
        file->setProperty(prop::dstIP, "10.0.0.2");
        file->setProperty(prop::srcPort, "54321");
        file->setProperty(prop::dstPort, "445");
        return std::make_shared<smb::SmbContext>(file, false);
    }

    // A 64-byte SMB2 packet header with no message body.
    std::vector<uint8_t> headerOnlyPacket() {
        std::vector<uint8_t> buf(64, 0);
        const uint32_t protocolId = smb::ProtocolId::SMB2_PACKET_HEADER_ID;  // "\xFESMB"
        const uint16_t command = smb::Smb2Commands::SMB2_CREATE;
        std::memcpy(buf.data(), &protocolId, sizeof(protocolId));            // bytes 0-3:  magic
        std::memcpy(buf.data() + 12, &command, sizeof(command));             // bytes 12-13: command
        return buf;
    }
}

TEST_CASE("SMB2: a body-less packet is rejected via SmbError, not std::out_of_range", "[smb]") {
    auto ctx = makeContext();
    const auto buf = headerOnlyPacket();   // 64 bytes: header present, body empty

    // Before the fix this threw std::out_of_range (rawData.at(0) on an empty body),
    // which escaped the SmbError catch clauses and aborted the whole capture.
    REQUIRE_THROWS_AS(smb::SmbPacket(buf.data(), buf.size(), ctx), SmbError);
}
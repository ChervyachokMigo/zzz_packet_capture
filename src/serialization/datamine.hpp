#pragma once

#include <cstdint>
#include <map>
#include <string>
#include "glaze/glaze.hpp"// IWYU pragma: keep
#include "util/serializable.hpp"


namespace serialization {
	constexpr std::string_view dataminePath = "assets/datamine.json";
	constexpr std::string_view datamineUrl = "https://github.com/AleXu224/zzz_packet_capture/raw/refs/heads/master/assets/datamine.json";

	struct Datamine {
		std::map<std::string, std::string> xorSeeds;
		uint32_t cmdPlayerGetTokenScRsp = 0;

		static inline const Datamine &get() {
			static auto datamine = util::serializable::fromFile<Datamine>(dataminePath);
			if (!datamine) {
				datamine = util::serializable::fromNetwork<Datamine>(datamineUrl);
				if (!datamine) {
					throw std::runtime_error("Failed to load latest datamine.json");
				}
				util::serializable::toFile(*datamine, dataminePath);
			}
			return *datamine;
		}
	};
}// namespace serialization
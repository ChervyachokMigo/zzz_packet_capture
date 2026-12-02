#include "core/app.hpp"
#include "crypto/xorpad.hpp"
#include "src/dispatch/dispatch.hpp"
#include "ui/home.hpp"
#include "util/debug.hpp"

#include <string_view>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {
	// Сиды из datamine.json → xorSeeds (актуальны для 3.4).
	// Меняй selectedRegion, если аккаунт не на Europe.
	struct RegionSeed { const char *region; uint64_t seed; };
	constexpr RegionSeed datamineSeeds[] = {
		{"Europe",    0x9543521FC9C8CAEDULL},
		{"America",   0x50C21982AC009AF2ULL},
		{"Asia",      0x1A7E69FE2F49590AULL},
		{"TW,HK,MO",  0x883B27204BF725D3ULL},
	};

	constexpr const char *selectedRegion = "Europe";

	void resolveInitialSeed() {
		// 1) пробуем dispatch (на случай, если version/seed/token когда-нибудь обновят)
		try {
			auto seeds = dispatch::deriveInitialSeeds();
			if (!seeds.empty()) {
				crypto::xorpad::initialSeed = seeds.front().second;
				debug::log("initialSeed derived from dispatch: {:016X} (region {})",
				           *crypto::xorpad::initialSeed, seeds.front().first);
				return;
			}
			debug::log("dispatch returned empty region list, falling back to datamine xorSeeds");
		} catch (const std::exception &e) {
			debug::log("dispatch failed ({}), falling back to datamine xorSeeds", e.what());
		}

		// 2) fallback: xorSeeds из datamine.json
		for (const auto &rs : datamineSeeds) {
			if (std::string_view{rs.region} == selectedRegion) {
				crypto::xorpad::initialSeed = rs.seed;
				debug::log("initialSeed from datamine xorSeeds [{}]: {:016X}",
				           rs.region, *crypto::xorpad::initialSeed);
				return;
			}
		}
		debug::log("initialSeed not set: no region '{}' in datamine seeds", selectedRegion);
	}
}// namespace

int main(int argc, char **argv) {
	using namespace squi;

#ifdef _WIN32
	if (AttachConsole(ATTACH_PARENT_PROCESS)) {
		FILE *stream = nullptr;
		freopen_s(&stream, "CONOUT$", "w", stdout);
		freopen_s(&stream, "CONOUT$", "w", stderr);
	}
#endif

	// --refresh-seed теперь только диагностика: печатает, что вернул dispatch.
	// Если пусто — просто увидишь сообщение. Ничего не пишет в initialSeed.
	if (argc > 1 && std::string_view{argv[1]} == "--refresh-seed") {
		try {
			auto seeds = dispatch::deriveInitialSeeds();
			if (seeds.empty()) {
				debug::log("dispatch returned empty region list");
			} else {
				for (const auto &[title, seed]: seeds) {
					debug::log("dispatch seed for {}: {:016X}", title, seed);
				}
			}
		} catch (const std::exception &e) {
			debug::log("dispatch error: {}", e.what());
		}
		return 0;
	}

	// Резолвим initialSeed: dispatch → fallback на datamine xorSeeds
	if (!crypto::xorpad::initialSeed) {
		resolveInitialSeed();
	}

	auto systemTheme = Theme::getSystemAccentColor();

	core::App app{
		.windowOptions{
			.name = "ZZZ Packet Capture",
		},
		.child = ui::Home{},
		.theme = Theme{
			.accent = systemTheme.value_or(Theme{}.accent),
		},
	};
	app.initialize();
	App::runAllWindows();
}
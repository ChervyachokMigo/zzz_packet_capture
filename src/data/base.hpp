#pragma once

#include "google/protobuf/unknown_field_set.h"
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <format>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace data {

	namespace detail {
		inline bool isValidUtf8(std::string_view s) {
			size_t i = 0;
			while (i < s.size()) {
				unsigned char c = static_cast<unsigned char>(s[i]);
				int len = (c < 0x80) ? 1
						: ((c & 0xE0) == 0xC0) ? 2
						: ((c & 0xF0) == 0xE0) ? 3
						: ((c & 0xF8) == 0xF0) ? 4
						: 0;
				if (len == 0) return false;
				if (i + len > s.size()) return false;
				for (int j = 1; j < len; ++j) {
					if ((static_cast<unsigned char>(s[i + j]) & 0xC0) != 0x80) return false;
				}
				i += len;
			}
			return true;
		}

		inline bool isPrintableText(std::string_view s) {
			if (s.empty()) return false;
			for (unsigned char c : s) {
				if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') return false;
				if (c == 0x7F) return false;
			}
			return isValidUtf8(s);
		}
	}// namespace detail

	struct BaseMember {
		uint64_t uid = 0;
		std::string nickname;
		std::string note;
		uint32_t role = 0;
		uint64_t joined_ts = 0;
		std::string joined_at;
		uint32_t avatar_id = 0;
	};

	struct BaseHistoryEntry {
		uint32_t seq = 0;
		uint64_t timestamp = 0;
		std::string datetime;
		uint64_t uid = 0;
		std::string nickname;
		std::string note;
		uint32_t mode_id = 0;
		std::string mode;

		std::optional<uint64_t> score;
		std::optional<double> top_percent;
		std::optional<uint64_t> coins;
		std::optional<uint64_t> stage_id;
		std::optional<std::string> stage_name;
		std::optional<std::string> rank;
	};

	struct BaseInfo {
		uint32_t base_id = 0;
		std::string base_name;
		size_t member_count = 0;
		size_t records_count = 0;
		std::vector<BaseMember> members;
		std::vector<BaseHistoryEntry> history;
	};

	struct BaseExportReport {
		std::string generated_at;
		std::vector<BaseInfo> bases;
	};

	inline std::string formatUnixTime(uint64_t ts) {
		if (ts == 0) return "";
		auto tp = std::chrono::system_clock::from_time_t(static_cast<std::time_t>(ts));
		auto zt = std::chrono::zoned_time{std::chrono::current_zone(), std::chrono::floor<std::chrono::seconds>(tp)};
		return std::format("{:%Y-%m-%d %H:%M:%S}", zt);
	}

	inline std::vector<uint64_t> readAllVarints(std::string_view bytes) {
		std::vector<uint64_t> vals;
		size_t pos = 0;
		while (pos < bytes.size()) {
			uint64_t v = 0;
			int shift = 0;
			while (pos < bytes.size()) {
				uint8_t c = static_cast<uint8_t>(bytes.at(pos++));
				v |= static_cast<uint64_t>(c & 0x7F) << shift;
				if ((c & 0x80) == 0) break;
				shift += 7;
				if (shift >= 64) break;
			}
			vals.push_back(v);
		}
		return vals;
	}

	inline std::string getBublikStageName(uint64_t stageId) {
		static const std::unordered_map<uint64_t, std::string> stages = {
			{102008, "Загородная иллюзия"},
			{102012, "Загородная иллюзия (Сложно)"},
			{102016, "Загородная иллюзия (Опасно)"},
			{102019, "Иллюзия района Януса"},
			{102022, "Загородная иллюзия"},
			{102024, "Загородная иллюзия"},
			{102026, "Загородная иллюзия"},
			{102028, "Загородная иллюзия"},
			{102030, "Загородная иллюзия"},
			{102032, "Иллюзия района Януса (Опасно)"},
			{102034, "Загородная иллюзия"},
			{102036, "Загородная иллюзия"},
			{102038, "Загородная иллюзия"},
			{102040, "Загородная иллюзия"},
			{102044, "Загородная иллюзия (Опасно)"},
			{12751,  "Загородная иллюзия (Сложно)"},
			{12752,  "Иллюзия района Януса"},
			{12754,  "Загородная иллюзия"},
		};
		if (auto it = stages.find(stageId); it != stages.end()) {
			return it->second;
		}
		if (stageId >= 102000 && stageId <= 102999) {
			return (stageId % 2 == 1) ? "Иллюзия района Януса" : "Загородная иллюзия";
		}
		return std::format("Локация {}", stageId);
	}
	struct BaseTracker {
		uint32_t currentRequestedBase = 0;
std::unordered_map<uint64_t, std::string> nicknames;
std::unordered_map<uint64_t, uint32_t> avatarsByUid;
		std::map<uint32_t, std::string> baseNames;
		std::map<uint32_t, std::map<uint64_t, BaseMember>> membersByBase;
		std::map<uint32_t, std::vector<BaseHistoryEntry>> historyByBase;
		std::map<uint32_t, std::set<std::tuple<uint64_t, uint32_t, uint64_t, uint32_t>>> seenRecords;
		std::set<uint32_t> ignoredBaseIds;
		std::vector<BaseHistoryEntry> pendingHistory;
		void collectNicknames(const google::protobuf::UnknownFieldSet &ufs) {
			uint64_t uid1 = 0, uid3 = 0;
			std::string str2, str4, str5;
			for (int i = 0; i < ufs.field_count(); ++i) {
				const auto &f = ufs.field(i);
				if (f.type() == google::protobuf::UnknownField::TYPE_VARINT) {
					if (f.number() == 1 && f.varint() >= 1000000000ULL) uid1 = f.varint();
					if (f.number() == 3 && f.varint() >= 1000000000ULL) uid3 = f.varint();
				} else if (f.type() == google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED) {
					const auto &s = f.length_delimited();
					if (!s.empty() && s.size() <= 64 && detail::isPrintableText(s)) {
						if (f.number() == 2) str2 = s;
						else if (f.number() == 4) str4 = s;
						else if (f.number() == 5) str5 = s;
					} else {
						google::protobuf::UnknownFieldSet nested;
						if (nested.ParseFromString(s) && nested.field_count() > 0) {
							collectNicknames(nested);
						}
					}
				}
			}
			if (uid1 != 0 && !str2.empty()) nicknames[uid1] = str2;
			if (uid1 != 0 && !str4.empty()) nicknames[uid1] = str4;
			if (uid3 != 0 && !str5.empty()) nicknames[uid3] = str5;
		}
		void flushPendingHistory() {
			if (pendingHistory.empty()) return;
			std::vector<BaseHistoryEntry> stillPending;
			for (auto &entry : pendingHistory) {
				std::vector<uint32_t> targetBases;
				for (const auto &[bid, mMap] : membersByBase) {
					if (mMap.contains(entry.uid)) targetBases.push_back(bid);
				}
				if (targetBases.empty()) {
					stillPending.push_back(std::move(entry));
					continue;
				}
				for (uint32_t bid : targetBases) {
					if (ignoredBaseIds.contains(bid)) continue;
					auto key = std::make_tuple(entry.uid, entry.seq, entry.timestamp, entry.mode_id);
					if (seenRecords[bid].contains(key)) continue;
					seenRecords[bid].insert(key);
					BaseHistoryEntry copy = entry;
					if (membersByBase.at(bid).contains(entry.uid)) {
						copy.note = membersByBase.at(bid).at(entry.uid).note;
						if (copy.nickname.empty()) copy.nickname = membersByBase.at(bid).at(entry.uid).nickname;
					}
					historyByBase[bid].push_back(std::move(copy));
				}
			}
			pendingHistory = std::move(stillPending);
		}
void parseBaseMembersPacket(const google::protobuf::UnknownFieldSet &ufs) {
    for (int i = 0; i < ufs.field_count(); ++i) {
        const auto &f = ufs.field(i);
        if (f.type() != google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED) continue;
        google::protobuf::UnknownFieldSet container;
        if (!container.ParseFromString(f.length_delimited())) continue;

        uint32_t baseId = 0;
        std::string bName;
        std::vector<BaseMember> parsedMembers;

        // Определяем формат:
        //  старый:  container.1 = baseId (VARINT), container.2 = member UFS
        //  cmd 425: container.1 = profile (LENGTH_DELIMITED), container.3 = ts,
        //           container.5 = note, container.6 = stats
        bool isCmd425 = false;
        for (int j = 0; j < container.field_count(); ++j) {
            const auto &cf = container.field(j);
            if (cf.number() == 1 && cf.type() == google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED) {
                isCmd425 = true;
                break;
            }
        }

        if (isCmd425) {
            BaseMember m{};
            for (int j = 0; j < container.field_count(); ++j) {
                const auto &cf = container.field(j);
                if (cf.number() == 1 && cf.type() == google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED) {
                    google::protobuf::UnknownFieldSet profile;
                    if (profile.ParseFromString(cf.length_delimited())) {
                        for (int k = 0; k < profile.field_count(); ++k) {
                            const auto &mf = profile.field(k);
                            if (mf.number() == 1 && mf.type() == google::protobuf::UnknownField::TYPE_VARINT) {
                                m.uid = mf.varint();
                            } else if (mf.number() == 2 && mf.type() == google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED) {
                                auto s = mf.length_delimited();
                                if (detail::isPrintableText(s)) m.nickname = s;
                            } else if (mf.number() == 3 && mf.type() == google::protobuf::UnknownField::TYPE_VARINT) {
                                m.avatar_id = static_cast<uint32_t>(mf.varint());
                            }
                        }
                    }
                } else if (cf.number() == 3 && cf.type() == google::protobuf::UnknownField::TYPE_VARINT) {
                    if (m.joined_ts == 0) {
                        m.joined_ts = cf.varint();
                        m.joined_at = formatUnixTime(m.joined_ts);
                    }
                } else if (cf.number() == 5 && cf.type() == google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED) {
                    auto s = cf.length_delimited();
                    if (detail::isPrintableText(s)) m.note = s;
                }
            }
if (m.uid < 1000000000ULL) continue;
if (auto it = nicknames.find(m.uid); it != nicknames.end() && m.nickname.empty())
    m.nickname = it->second;
if (m.avatar_id != 0) avatarsByUid[m.uid] = m.avatar_id;   // ← новая строка

            // У cmd 425 нет baseId — берём текущую запрошенную базу
            uint32_t bid = currentRequestedBase;
            if (bid != 0) {
                if (ignoredBaseIds.contains(bid)) continue;
                parsedMembers.push_back(std::move(m));
                baseId = bid;
            } else {
                // baseId неизвестен — обновляем существующего участника по uid во всех базах
                for (auto &[b, mmap] : membersByBase) {
                    if (auto it = mmap.find(m.uid); it != mmap.end()) {
                        it->second.avatar_id = m.avatar_id;
                        if (!m.note.empty()) it->second.note = m.note;
                        if (!m.nickname.empty()) it->second.nickname = m.nickname;
                        if (m.joined_ts != 0) {
                            it->second.joined_ts = m.joined_ts;
                            it->second.joined_at = m.joined_at;
                        }
                    }
                }
                continue;
            }
        } else {
            // старый формат — без изменений
            for (int j = 0; j < container.field_count(); ++j) {
                const auto &cf = container.field(j);
                if (cf.number() == 1 && cf.type() == google::protobuf::UnknownField::TYPE_VARINT) {
                    baseId = static_cast<uint32_t>(cf.varint());
                } else if (cf.type() == google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED) {
                    google::protobuf::UnknownFieldSet mUfs;
                    if (cf.number() == 2 && mUfs.ParseFromString(cf.length_delimited())) {
                        BaseMember m{};
                        for (int k = 0; k < mUfs.field_count(); ++k) {
                            const auto &mf = mUfs.field(k);
                            if (mf.number() == 1 && mf.type() == google::protobuf::UnknownField::TYPE_VARINT) m.uid = mf.varint();
                            else if (mf.number() == 2 && mf.type() == google::protobuf::UnknownField::TYPE_VARINT) m.role = static_cast<uint32_t>(mf.varint());
                            else if (mf.number() == 3 && mf.type() == google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED) {
                                auto s = mf.length_delimited();
                                if (detail::isPrintableText(s)) m.note = s;
                            }
                            else if (mf.number() == 3 && mf.type() == google::protobuf::UnknownField::TYPE_VARINT)
                                m.avatar_id = static_cast<uint32_t>(mf.varint());
                            else if (mf.number() == 4 && mf.type() == google::protobuf::UnknownField::TYPE_VARINT) {
                                m.joined_ts = mf.varint();
                                m.joined_at = formatUnixTime(m.joined_ts);
                            }
                        }
if (m.uid >= 1000000000ULL) {
    if (m.avatar_id == 0) {
        if (auto it = avatarsByUid.find(m.uid); it != avatarsByUid.end())
            m.avatar_id = it->second;
    }
    parsedMembers.push_back(std::move(m));
}
                    } else if (cf.number() != 2 && bName.empty() && !cf.length_delimited().empty()
                            && cf.length_delimited().size() <= 64
                            && detail::isPrintableText(cf.length_delimited())) {
                        bName = cf.length_delimited();
                    }
                }
            }
        }

        if (baseId == 0 || parsedMembers.empty()) continue;
        if (ignoredBaseIds.contains(baseId)) continue;
        if (!bName.empty()) baseNames[baseId] = bName;
        else baseNames.try_emplace(baseId, "");
		for (auto &m : parsedMembers) {
			if (auto it = nicknames.find(m.uid); it != nicknames.end() && m.nickname.empty()) m.nickname = it->second;
			auto &slot = membersByBase[baseId][m.uid];
			uint32_t old_avatar = slot.avatar_id;
			slot = std::move(m);
			if (slot.avatar_id == 0) {
				if (old_avatar != 0) slot.avatar_id = old_avatar;
				else if (auto it = avatarsByUid.find(slot.uid); it != avatarsByUid.end())
					slot.avatar_id = it->second;
			}
		}
    }
    flushPendingHistory();
}
		void parseBaseRequestPacket(const google::protobuf::UnknownFieldSet &ufs) {
			for (int i = 0; i < ufs.field_count(); ++i) {
				const auto &f = ufs.field(i);
				if (f.number() != 13 || f.type() != google::protobuf::UnknownField::TYPE_VARINT) continue;
				auto v = f.varint();
				// base_id — реальный, обычно в диапазоне [100, 100000000]
				// 339, 3, 1 — это НЕ base_id, это что-то другое в чужом пакете
				if (v < 1000 || v > 100'000'000ULL) continue;
				currentRequestedBase = static_cast<uint32_t>(v);
			}
		}

		bool parseBaseHistoryPacket(const google::protobuf::UnknownFieldSet &ufs) {
			bool addedAny = false;
			for (int i = 0; i < ufs.field_count(); ++i) {
				const auto &f = ufs.field(i);
				if (f.type() != google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED) continue;
				if (f.number() != 2 && f.number() != 9) continue;
				google::protobuf::UnknownFieldSet entryUfs;
				if (!entryUfs.ParseFromString(f.length_delimited())) continue;
				uint32_t modeId = 0, seq = 0;
				uint64_t ts = 0, uid = 0;
				std::string rawPayload;
				for (int j = 0; j < entryUfs.field_count(); ++j) {
					const auto &ef = entryUfs.field(j);
					if (ef.number() == 1 && ef.type() == google::protobuf::UnknownField::TYPE_VARINT) modeId = static_cast<uint32_t>(ef.varint());
					else if (ef.number() == 2 && ef.type() == google::protobuf::UnknownField::TYPE_VARINT) ts = ef.varint();
					else if (ef.number() == 3 && ef.type() == google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED) rawPayload = ef.length_delimited();
					else if (ef.number() == 4 && ef.type() == google::protobuf::UnknownField::TYPE_VARINT) seq = static_cast<uint32_t>(ef.varint());
					else if (ef.number() == 5 && ef.type() == google::protobuf::UnknownField::TYPE_VARINT) uid = ef.varint();
				}
				// отсеиваем мусор от чужих пакетов
				if (uid < 1'000'000'000ULL) continue;              // реальный HoYo uid >= 1e9
				if (ts < 1'500'000'000ULL || ts > 2'500'000'000ULL) continue; // 2020..2049
				// только штурм и шиюй (Бублик mode 5, служебные 4 и прочее — вон)
				if (modeId != 2 && modeId != 3 && modeId != 6) continue;
				if (uid == 0 || modeId == 0) continue;
				std::vector<uint32_t> targetBases;

				// 1) если открыта конкретная база и этот uid — её участник — привязываем туда
				if (currentRequestedBase != 0
					&& membersByBase.contains(currentRequestedBase)
					&& membersByBase.at(currentRequestedBase).contains(uid)) {
					targetBases.push_back(currentRequestedBase);
				}
				// 2) иначе ищем базу, где uid реально в списке участников
				else {
					for (const auto &[bid, mMap] : membersByBase)
						if (mMap.contains(uid)) targetBases.push_back(bid);
				}

				auto vs = readAllVarints(rawPayload);
				uint64_t v1 = vs.size() >= 1 ? vs.at(0) : 0;
				uint64_t v2 = vs.size() >= 2 ? vs.at(1) : 0;
				BaseHistoryEntry baseEntry{ .seq = seq, .timestamp = ts, .datetime = formatUnixTime(ts), .uid = uid, .nickname = nicknames.contains(uid) ? nicknames.at(uid) : "", .mode_id = modeId };
				if (modeId == 5) {
					baseEntry.mode = "Операция «Бублик»";
					if (vs.size() >= 2) { baseEntry.stage_id = v1; baseEntry.stage_name = getBublikStageName(v1); baseEntry.coins = v2; }
					else if (vs.size() == 1) baseEntry.coins = v1;
				} else if (modeId == 2 || modeId == 6) {
					baseEntry.mode = (modeId == 2) ? "Опасный штурм — испытание" : "Опасный штурм — стойкость";
					if (vs.size() >= 2) { baseEntry.score = v1; baseEntry.top_percent = static_cast<double>(v2) / 100.0; }
				} else if (modeId == 3) {
					baseEntry.mode = "Оборона Шиюй";
					baseEntry.rank = "S";
					if (!vs.empty()) baseEntry.score = *std::max_element(vs.begin(), vs.end());
				} else {
					baseEntry.mode = std::format("Режим {}", modeId);
				}

				if (targetBases.empty()) {
					pendingHistory.push_back(std::move(baseEntry));
					continue;
				}
				for (uint32_t bid : targetBases) {
					if (ignoredBaseIds.contains(bid)) continue;
					auto key = std::make_tuple(uid, seq, ts, modeId);
					if (seenRecords[bid].contains(key)) continue;
					seenRecords[bid].insert(key);
					BaseHistoryEntry copy = baseEntry;
					if (membersByBase.contains(bid) && membersByBase.at(bid).contains(uid)) {
						copy.note = membersByBase.at(bid).at(uid).note;
						if (copy.nickname.empty()) copy.nickname = membersByBase.at(bid).at(uid).nickname;
					}
					historyByBase[bid].push_back(std::move(copy));
					addedAny = true;
				}
			}
			return addedAny;
		}

		[[nodiscard]] BaseExportReport buildReport() const {
			BaseExportReport report{ .generated_at = formatUnixTime(static_cast<uint64_t>(std::time(nullptr))) };
			std::set<uint32_t> allBaseIds;
			for (const auto &[bid, _] : membersByBase) allBaseIds.insert(bid);
			for (const auto &[bid, _] : historyByBase) allBaseIds.insert(bid);
			for (uint32_t bid : allBaseIds) {
				if (ignoredBaseIds.contains(bid)) continue;
				BaseInfo info{ .base_id = bid, .base_name = baseNames.contains(bid) ? baseNames.at(bid) : "" };
				if (auto mit = membersByBase.find(bid); mit != membersByBase.end()) {
for (const auto &[uid, m] : mit->second) {
    BaseMember copy = m;
    if (copy.nickname.empty() && nicknames.contains(uid)) copy.nickname = nicknames.at(uid);
    if (copy.avatar_id == 0) {
        if (auto it = avatarsByUid.find(uid); it != avatarsByUid.end())
            copy.avatar_id = it->second;
    }
    info.members.push_back(std::move(copy));
}
				}
				if (auto hit = historyByBase.find(bid); hit != historyByBase.end()) {
					info.history = hit->second;
					for (auto &h : info.history) {
						if (h.nickname.empty()) {
							if (auto nit = nicknames.find(h.uid); nit != nicknames.end()) {
								h.nickname = nit->second;
							} else if (auto mit = membersByBase.find(bid); mit != membersByBase.end()) {
								if (auto mm = mit->second.find(h.uid); mm != mit->second.end()) {
									h.nickname = mm->second.nickname;
								}
							}
						}
					}
					std::sort(info.history.begin(), info.history.end(), [](const BaseHistoryEntry &a, const BaseHistoryEntry &b) { return a.timestamp > b.timestamp; });
				}
				info.member_count = info.members.size();
				info.records_count = info.history.size();
				report.bases.push_back(std::move(info));
			}
			return report;
		}
	};
}

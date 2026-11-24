import re
import json
from datetime import datetime
from collections import defaultdict

log_text = open("last_session.log", encoding="utf-8", errors="ignore").read()
clean_log = re.sub(r"^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]\s*", "", log_text, flags=re.M)

# 1. Собираем ники по UID со всего лога
names = {}
for m in re.finditer(r"1:\s*(150\d{7})\s*\n\s*2:\s*\"([^\"]+)\"", clean_log):
    names[m.group(1)] = m.group(2)
for m in re.finditer(r"3:\s*(150\d{7})\s*\n\s*5:\s*\"([^\"]+)\"", clean_log):
    names[m.group(1)] = m.group(2)

# 2. Собираем все базы, названия, участников, роли, время входа и примечания
bases_info = {}
base_members = defaultdict(set)
base_member_details = defaultdict(dict)
base_notes = defaultdict(dict)

for m in re.finditer(r"(?:^|\n)\s*1:\s*(\d{3,8})\s*\n((?:\s*2\s*\{[^\}]*\}\s*\n)+)", clean_log):
    base_id = m.group(1)
    members_block = m.group(2)
    uids_found = re.findall(r"1:\s*(150\d{7})", members_block)
    if not uids_found:
        continue
    bases_info.setdefault(base_id, "")
    for mb in re.finditer(r"2\s*\{([^\}]*)\}", members_block):
        b = mb.group(1)
        u = re.search(r"1:\s*(150\d{7})", b)
        if u:
            uid = u.group(1)
            base_members[base_id].add(uid)
            rl = re.search(r"2:\s*(\d+)", b)
            nt = re.search(r"3:\s*\"([^\"]+)\"", b)
            jt = re.search(r"4:\s*(\d+)", b)
            note_val = nt.group(1) if nt else ""
            if note_val:
                base_notes[base_id][uid] = note_val
            joined_ts = int(jt.group(1)) if jt else 0
            base_member_details[base_id][uid] = {
                "uid": int(uid),
                "nickname": names.get(uid, ""),
                "note": note_val,
                "role": int(rl.group(1)) if rl else 0,
                "joined_ts": joined_ts,
                "joined_at": datetime.fromtimestamp(joined_ts).strftime("%Y-%m-%d %H:%M:%S") if joined_ts else None,
            }

for base_id in list(bases_info.keys()):
    m_name = re.search(rf"1:\s*{base_id}\s*\n(?:\s*\d+:\s*[^\n]+\n){{0,4}}?\s*\d+:\s*\"([^\"]+)\"", clean_log)
    if m_name and not m_name.group(1).startswith("150"):
        bases_info[base_id] = m_name.group(1)

# Справочник известных ID локаций/сложностей Операции «Бублик»
BUBLIK_STAGES = {
    102008: "Загородная иллюзия",
    102012: "Загородная иллюзия (Сложно)",
    102016: "Загородная иллюзия (Опасно)",
    102019: "Иллюзия района Януса",
    102022: "Загородная иллюзия",
    102024: "Загородная иллюзия",
    102026: "Загородная иллюзия",
    102028: "Загородная иллюзия",
    102030: "Загородная иллюзия",
    102032: "Иллюзия района Януса (Опасно)",
    102034: "Загородная иллюзия",
    102036: "Загородная иллюзия",
    102038: "Загородная иллюзия",
    102040: "Загородная иллюзия",
    102044: "Загородная иллюзия (Опасно)",
    12751:  "Загородная иллюзия (Сложно)",
    12752:  "Иллюзия района Януса",
    12754:  "Загородная иллюзия",
}

def get_bublik_stage_name(stage_id):
    if stage_id in BUBLIK_STAGES:
        return BUBLIK_STAGES.get(stage_id)
    if 102000 <= stage_id <= 102999:
        return "Иллюзия района Януса" if (stage_id % 2 == 1) else "Загородная иллюзия"
    return f"Локация {stage_id}"

def read_all_varints(b):
    pos, vals = 0, []
    while pos < len(b):
        v, shift = 0, 0
        while pos < len(b):
            c = b[pos]; pos += 1
            v |= (c & 0x7F) << shift
            if not (c & 0x80): break
            shift += 7
        vals.append(v)
    return vals

# 3. Разбираем все cmd 7835 с привязкой к базе
cmd_blocks = re.split(r"(?=\ncmd \d+ \(\d+ bytes\):)", "\n" + clean_log)

current_requested_base = None
grouped_records = defaultdict(list)
seen_per_base = defaultdict(set)

for chunk in cmd_blocks:
    chunk = chunk.strip()
    if not chunk:
        continue

    if chunk.startswith("cmd 5945"):
        m_req = re.search(r"13:\s*(\d{3,8})", chunk)
        if m_req:
            current_requested_base = m_req.group(1)
        continue

    if not chunk.startswith("cmd 7835"):
        continue

    blocks = re.findall(r"2\s*\{((?:[^{}]|\{[^{}]*\})*)\}", chunk)
    for blk in blocks:
        m_uid = re.search(r"^\s*5:\s*(150\d{7})", blk, re.M)
        if not m_uid:
            continue
        uid = m_uid.group(1)

        m_type = re.search(r"^\s*1:\s*(\d+)", blk, re.M)
        etype = int(m_type.group(1)) if m_type else 0
        if etype in (0, 4):
            continue

        m_ts = re.search(r"^\s*2:\s*(\d+)", blk, re.M)
        m_seq = re.search(r"^\s*4:\s*(\d+)", blk, re.M)
        ts = int(m_ts.group(1)) if m_ts else 0
        seq = int(m_seq.group(1)) if m_seq else None

        if current_requested_base and (not base_members[current_requested_base] or uid in base_members[current_requested_base]):
            target_bases = [current_requested_base]
        else:
            matched = [bid for bid, uids in base_members.items() if uid in uids]
            target_bases = matched if matched else ["other"]

        m_sub = re.search(r"3\s*\{\s*(\d+):\s*(0x[0-9A-Fa-f]+|\d+)\s*\}", blk)
        m_hex = re.search(r"^\s*3:\s*([0-9A-Fa-f]{4,})\s*$", blk, re.M)
        m_str = re.search(r"^\s*3:\s*\"(.*)\"\s*$", blk, re.M)

        vs = []
        if m_sub:
            k = int(m_sub.group(1))
            v = int(m_sub.group(2), 16) if m_sub.group(2).startswith("0x") else int(m_sub.group(2))
            vs = [k * 8, v]
        elif m_hex:
            vs = read_all_varints(bytes.fromhex(m_hex.group(1)))
        elif m_str:
            vs = read_all_varints(m_str.group(1).encode("utf-8", errors="ignore"))

        it = iter(vs)
        v1 = next(it, None)
        v2 = next(it, None)

        entry_data = {
            "seq": seq,
            "timestamp": ts,
            "datetime": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else None,
            "uid": int(uid),
            "nickname": names.get(uid, ""),
            "mode_id": etype,
        }

        if etype == 5:  # Операция «Бублик»
            entry_data["mode"] = "Операция «Бублик»"
            if v1 is not None and v2 is not None:
                entry_data["stage_id"] = v1
                entry_data["stage_name"] = get_bublik_stage_name(v1)
                entry_data["coins"] = v2
            elif v1 is not None:
                entry_data["coins"] = v1
        elif etype == 2:  # Опасный штурм — испытание
            entry_data["mode"] = "Опасный штурм — испытание"
            if v1 is not None and v2 is not None:
                entry_data["score"] = v1
                entry_data["top_percent"] = round(v2 / 100.0, 2)
        elif etype == 6:  # Опасный штурм — стойкость
            entry_data["mode"] = "Опасный штурм — стойкость"
            if v1 is not None and v2 is not None:
                entry_data["score"] = v1
                entry_data["top_percent"] = round(v2 / 100.0, 2)
        elif etype == 3:  # Оборона Шиюй (оценка S)
            entry_data["mode"] = "Оборона Шиюй"
            entry_data["rank"] = "S"
            entry_data["score"] = max(vs) if vs else None
        else:
            entry_data["mode"] = f"Режим {etype}"
            entry_data["raw_values"] = vs

        for bid in target_bases:
            rec_key = (uid, seq, ts, etype, tuple(vs))
            if rec_key in seen_per_base[bid]:
                continue
            seen_per_base[bid].add(rec_key)
            rec_copy = dict(entry_data)
            rec_copy["note"] = base_notes.get(bid, {}).get(uid, "")
            grouped_records[bid].append(rec_copy)

# 4. Формируем итоговый JSON
json_output = {
    "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    "bases": []
}

for bid in sorted(grouped_records.keys(), key=lambda x: (x == "other", x)):
    recs = sorted(grouped_records[bid], key=lambda r: r.get("timestamp", 0), reverse=True)
    members_list = []
    for uid in sorted(base_members.get(bid, [])):
        info = dict(base_member_details[bid].get(uid, {"uid": int(uid)}))
        if not info.get("nickname"):
            info["nickname"] = names.get(uid, "")
        members_list.append(info)

    json_output["bases"].append({
        "base_id": int(bid) if bid.isdigit() else bid,
        "base_name": bases_info.get(bid, ""),
        "member_count": len(members_list),
        "records_count": len(recs),
        "members": members_list,
        "history": recs
    })

with open("all_bases_report.json", "w", encoding="utf-8") as f:
    json.dump(json_output, f, ensure_ascii=False, indent=2)

print(f"Готово! Экспортировано баз: {len(json_output.get('bases', []))} -> all_bases_report.json")

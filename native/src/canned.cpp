// SPDX-License-Identifier: MIT
// Canned DNFs, live part. Port of the F1 hub's canned-events DNF code (f1-26-script, features.py Canned).
// No hooks and no extra bindings: the game's code is searched at run time, so it works on more than one build.
//
// How the game does it (see MODLOG "Canned events v3"):
//  - CannedEventsSystem holds a config (game.dat, not the database): per category a minimum lap count and a
//    13-slot race-length factor table. When a race loads, the scheduler rolls per category
//    random(round(min x f), round(max x f)) events, f = table[race length slot], and skips the category when the
//    race has fewer laps than the minimum. min/max come from the database (db/dnf.json sets those).
//  - The rolled events live in the race state ([system + race_field]): race+0x198 is a vector of {?, tracker*},
//    one tracker per car: +0x78 car index, +0x88 human (never gets events), +0xa0 the DNF failure
//    {u8 type (7 = none), u8 status (0 waiting, 2 done), u16, u32 lap, f32 arm point (lap fraction)}.
//    The game fires it once the car's completed laps reach `lap` and its lap fraction passes the arm point.
// This plugin: sets the Failures minimum laps to 0 and the factors to 1.0 (option full_count), can park every
// rolled DNF so it only happens when fired (option timing), and fires one now (Race Control panel).
#include <algorithm>
#include <array>
#include <atomic>
#include <map>
#include <cstdio>
#include <mutex>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>
#include "kizi_mem.hpp"
#include "osd.hpp"

SWOFTY_SETTING(bool, full_count, true);
SWOFTY_SETTING(std::string_view, timing, "game");
SWOFTY_SETTING(std::string_view, target, "random");
SWOFTY_SETTING(std::string_view, spread, "random");
SWOFTY_SETTING(bool, shuffle, true);
SWOFTY_SETTING(bool, osd_message, true);
SWOFTY_SETTING(std::string_view, wing_failures, "off");
SWOFTY_SETTING(std::string_view, wing_damage, "random");

namespace {

// --- image search ----------------------------------------------------------------------------------------------
struct Range {
    uintptr_t a, b;
};

bool readable(DWORD p)
{
    if (p & (PAGE_GUARD | PAGE_NOACCESS))
        return false;
    return p & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                PAGE_EXECUTE_WRITECOPY);
}

// Readable parts of the image's sections; code = sections the game runs code from (.xtls on Steam, .bss on
// other builds, .text), else every other section (strings).
std::vector<Range> image_ranges(bool code)
{
    std::vector<Range> out;
    auto base = kizi::image_base();
    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(base);
    auto nt = reinterpret_cast<const IMAGE_NT_HEADERS *>(base + dos->e_lfanew);
    auto sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        char name[9] = {};
        memcpy(name, sec->Name, 8);
        std::string_view n(name);
        bool is_code = (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) || n == ".xtls" || n == ".bss" || n == ".text";
        if (is_code != code)
            continue;
        uintptr_t a = base + sec->VirtualAddress, end = a + sec->Misc.VirtualSize;
        while (a < end) {
            MEMORY_BASIC_INFORMATION m;
            if (!VirtualQuery(reinterpret_cast<void *>(a), &m, sizeof m))
                break;
            uintptr_t rend = std::min<uintptr_t>(end, reinterpret_cast<uintptr_t>(m.BaseAddress) + m.RegionSize);
            if (m.State == MEM_COMMIT && readable(m.Protect))
                out.push_back({a, rend});
            a = rend;
        }
    }
    return out;
}

struct Pattern {
    std::vector<uint8_t> b, m;                       // bytes, mask (0 = wildcard)
    explicit Pattern(const char *s)
    {
        while (*s) {
            if (*s == ' ') {
                s++;
                continue;
            }
            if (s[0] == '?') {
                b.push_back(0), m.push_back(0);
                s += s[1] == '?' ? 2 : 1;
                continue;
            }
            b.push_back(uint8_t(strtoul(std::string(s, 2).c_str(), nullptr, 16))), m.push_back(0xff);
            s += 2;
        }
    }
    bool at(const uint8_t *p) const
    {
        for (size_t i = 0; i < b.size(); i++)
            if ((p[i] & m[i]) != b[i])
                return false;
        return true;
    }
};

// Every match of the pattern in the ranges; fn(address) returns false to stop.
template <class F> void find_all(const std::vector<Range> &ranges, const Pattern &p, F fn)
{
    for (auto r : ranges) {
        if (r.b - r.a < p.b.size())
            continue;
        auto s = reinterpret_cast<const uint8_t *>(r.a), last = reinterpret_cast<const uint8_t *>(r.b - p.b.size());
        for (auto q = s; q <= last; q++) {
            q = static_cast<const uint8_t *>(memchr(q, p.b[0], last - q + 1));
            if (!q)
                break;
            if (p.at(q) && !fn(reinterpret_cast<uintptr_t>(q)))
                return;
        }
    }
}

bool search(const uint8_t *s, size_t n, const Pattern &p, size_t &pos, size_t from = 0)
{
    for (size_t i = from; i + p.b.size() <= n; i++)
        if (p.at(s + i)) {
            pos = i;
            return true;
        }
    return false;
}

// Address of a NUL-terminated string that is not the tail of a longer one.
uintptr_t find_string(const std::vector<Range> &data, const char *text)
{
    size_t n = strlen(text) + 1;
    for (auto r : data)
        for (auto q = reinterpret_cast<const char *>(r.a) + 1; q + n <= reinterpret_cast<const char *>(r.b); q++) {
            q = static_cast<const char *>(memchr(q, text[0], reinterpret_cast<const char *>(r.b) - q));
            if (!q || q + n > reinterpret_cast<const char *>(r.b))
                break;
            if (q[-1] == 0 && memcmp(q, text, n) == 0)
                return reinterpret_cast<uintptr_t>(q);
        }
    return 0;
}

int32_t rel(uintptr_t a) { return *reinterpret_cast<const int32_t *>(a); }

// `lea rdx,[rip+target]` instructions in code.
std::vector<uintptr_t> lea_rdx_refs(const std::vector<Range> &code, uintptr_t target)
{
    std::vector<uintptr_t> out;
    find_all(code, Pattern("48 8D 15"), [&](uintptr_t a) {
        if (a + 7 + rel(a + 3) == target)
            out.push_back(a);
        return true;
    });
    return out;
}

// --- what we find once -----------------------------------------------------------------------------------------
uintptr_t g_key;                      // CannedEventsSystem registration key (the heap object sits next to it)
uint32_t g_cfg_field, g_race_field;   // system + cfg_field = config, system + race_field = race state
uint32_t g_fail_t, g_fail_x;          // config + T = Failures minimum laps, config + X = 13 race-length factors
// the race's lap count: session = [[[race+8]+A]+B], laps = u32 [session+LA] ^ u32 [session+LB] (from the scheduler)
uint32_t g_sess_a, g_sess_b, g_laps_a, g_laps_b;
std::atomic<uintptr_t> g_sys{0};

// Offsets at the end of a race-length table setup, right before `lea rdx,[rip+"canned_events.<cat>..."]`:
// `mov [reg+T],eax` then `lea rcx,[reg+X]` (or `mov rcx,rdx; add rcx,X`), X = T + 4.
bool decode_store_before(uintptr_t ref, uint32_t &t, uint32_t &x)
{
    auto p = reinterpret_cast<const uint8_t *>(ref);
    struct Form {
        int len;
        const char *pat;
        int at, wide;
    };
    const Form B[] = {{4, "49 8D 48", 3, 0}, {7, "49 8D 88", 3, 1}, {10, "48 89 D1 48 81 C1", 6, 1}};
    const Form A[] = {{4, "41 89 40", 3, 0}, {7, "41 89 80", 3, 1}, {6, "89 82", 2, 1}};
    for (auto &b : B) {
        auto pb = p - b.len;
        if (!Pattern(b.pat).at(pb))
            continue;
        uint32_t xv = b.wide ? *reinterpret_cast<const uint32_t *>(pb + b.at) : pb[b.at];
        for (auto &a : A) {
            auto pa = pb - a.len;
            if (!Pattern(a.pat).at(pa))
                continue;
            uint32_t tv = a.wide ? *reinterpret_cast<const uint32_t *>(pa + a.at) : pa[a.at];
            if (xv == tv + 4) {
                t = tv, x = xv;
                return true;
            }
        }
    }
    return false;
}

// A game system's registration key: `lea rax,[rip+KEY]; mov [rsp+0x30],rax ... lea rdx,[rip+"<name>"]`.
// The system object sits on the heap right after a qword holding the key.
uintptr_t key_for(const std::vector<Range> &code, const std::vector<Range> &data, const char *name)
{
    uintptr_t key = 0;
    if (uintptr_t s = find_string(data, name))
        for (uintptr_t r : lea_rdx_refs(code, s)) {
            auto back = reinterpret_cast<const uint8_t *>(r - 0xc0);
            Pattern p("48 8D 05 ?? ?? ?? ?? 48 89 44 24 30");
            for (size_t pos = 0, from = 0; search(back, 0xc0, p, pos, from); from = pos + 1)
                key = r - 0xc0 + pos + 7 + rel(r - 0xc0 + pos + 3);
            if (key)
                break;
        }
    return key;
}

uintptr_t g_sc_key;                   // SafetyCarLogicSystem registration key

// --- front wing damage -------------------------------------------------------------------------------------------
// The game keeps every car in a table indexed by vehicle id (the trackers' +0x78). A car's front wing is a
// racing::collision::F1WingDamage at vehicle + W: +0x38 the damage that breaks the wing, +0x48 / +0x4c the left /
// right damage. F1WingDamage::setNetBits(wing, bits) is what multiplayer uses to copy a wing's state onto another
// player's car: bits = left << 5 | right, each 0..30 (30 = the full breaking damage); it sets both values and the
// wing's look. The telemetry damage packet reads the same object (front left / right wing damage).
using SetNetBits = void (*)(void *, int);
uintptr_t g_vehicles;                 // the vehicle table
uint32_t g_wing_field;                // vehicle + this = the front wing object
SetNetBits g_set_wing;

void resolve_wing(const std::vector<Range> &code)
{
    // telemetry writer: lea rax,[rip+TABLE]; mov rcx,[rax+rdi*8]; test rcx,rcx; jz ..; mov r14,[rcx+..]
    find_all(code, Pattern("48 8D 05 ?? ?? ?? ?? 48 8B 0C F8 48 85 C9 0F 84 ?? ?? ?? ?? 4C 8B B1"), [&](uintptr_t a) {
        g_vehicles = a + 7 + rel(a + 3);
        return false;
    });
    // the same writer, front wing damage: mov r8,[rcx+W]; vmovss xmm0,[r8+48h]; vmovss xmm1,[r8+34h]
    find_all(code, Pattern("4C 8B 81 ?? ?? ?? ?? C4 C1 7A 10 40 48 C4 C1 7A 10 48 34"), [&](uintptr_t a) {
        g_wing_field = uint32_t(rel(a + 3));
        return false;
    });
    // F1WingDamage::setNetBits(this, bits): push rsi; push rdi; sub rsp,58h; (save xmm7, xmm6); mov edi,edx; mov rsi,rcx
    find_all(code, Pattern("56 57 48 83 EC 58 C5 F8 29 7C 24 40 C5 F8 29 74 24 30 89 D7 48 89 CE"), [&](uintptr_t a) {
        g_set_wing = reinterpret_cast<SetNetBits>(a);
        return false;
    });
    swofty::log("[canned] front wing damage %s (vehicles %s, wing +%#x, setNetBits %s)",
                g_vehicles && g_wing_field && g_set_wing ? "available" : "NOT available", g_vehicles ? "found" : "-",
                g_wing_field, g_set_wing ? "found" : "-");
}

bool resolve()
{
    auto code = image_ranges(true), data = image_ranges(false);
    // 1. registration keys
    g_key = key_for(code, data, "CannedEventsSystem");
    g_sc_key = key_for(code, data, "SafetyCarLogicSystem");
    resolve_wing(code);
    // 2. Failures minimum laps / factor table, and (from the loader's tail) the config field
    uintptr_t faults_ref = 0;
    for (const char *cat : {"Faults", "Failures"}) {
        std::string name = std::string("canned_events.") + cat + ".RaceLengthPercentages";
        uintptr_t s = find_string(data, name.c_str());
        auto refs = s ? lea_rdx_refs(code, s) : std::vector<uintptr_t>{};
        if (refs.size() != 1) {
            swofty::log("[canned] %s table code: %d matches", cat, (int)refs.size());
            return false;
        }
        if (std::string_view(cat) == "Faults")
            faults_ref = refs[0];
        else if (!decode_store_before(refs[0], g_fail_t, g_fail_x)) {
            swofty::log("[canned] Failures table offsets not decoded");
            return false;
        }
    }
    {
        size_t pos = 0;
        auto tail = reinterpret_cast<const uint8_t *>(faults_ref);
        Pattern p("49 8B B7 ?? ?? ?? ?? 49 89 87");
        for (size_t from = 0; search(tail, 0x4000, p, pos, from); from = pos + 1)
            if (rel(faults_ref + pos + 3) == rel(faults_ref + pos + 10)) {
                g_cfg_field = uint32_t(rel(faults_ref + pos + 3));
                break;
            }
    }
    // 3. race state field, from the scheduler: mov rsi,[rdi+R]; mov rbx,[rsi+..]; mov r14,[rsi+..]; cmp rbx,r14,
    //    then the count fields converted to float (vcvtsi2sd from [rsi+MIN] / [rsi+MAX])
    find_all(code, Pattern("48 8B B7 ?? ?? ?? ?? 48 8B 9E ?? ?? ?? ?? 4C 8B B6 ?? ?? ?? ?? 4C 39 F3"), [&](uintptr_t a) {
        auto body = reinterpret_cast<const uint8_t *>(a);
        size_t p1 = 0, p2 = 0;
        if (search(body, 0x300, Pattern("8B 46 ?? C4 E1 F2 2A C0"), p1) &&
            search(body, std::min<size_t>(0x300, p1 + 8 + 40 + 7), Pattern("8B 46 ?? C4 E1 EA 2A"), p2, p1 + 8)) {
            g_race_field = uint32_t(rel(a + 3));
            return false;
        }
        return true;
    });
    // 4. lap count, from the scheduler: mov rax,[rsi+8]; mov rcx,[rax+A]; mov rcx,[rcx+B]; movzx r8d,byte [rcx+S];
    //    cmp r8,0Ch ... mov edx,[rcx+LA]; xor edx,[rcx+LB]
    find_all(code, Pattern("48 8B 46 08 48 8B 48 ?? 48 8B 89 ?? ?? ?? ?? 44 0F B6 41 ?? 49 83 F8 0C"), [&](uintptr_t a) {
        auto body = reinterpret_cast<const uint8_t *>(a);
        size_t p = 0;
        if (search(body, 26 + 48 + 12, Pattern("8B 91 ?? ?? ?? ?? 33 91 ?? ?? ?? ??"), p, 26)) {
            g_sess_a = body[7], g_sess_b = uint32_t(rel(a + 11));
            g_laps_a = uint32_t(rel(a + p + 2)), g_laps_b = uint32_t(rel(a + p + 8));
            return false;
        }
        return true;
    });
    swofty::log("[canned] lap count %s (session +%#x/+%#x, laps +%#x ^ +%#x)", g_laps_a ? "found" : "NOT found",
                g_sess_a, g_sess_b, g_laps_a, g_laps_b);
    swofty::log("[canned] safety-car logic key %s", g_sc_key ? "found" : "NOT found (no safety car hotkey)");
    swofty::log("[canned] key %s, config +%#x, race +%#x, Failures min-laps +%#x table +%#x",
                g_key ? "found" : "NOT found", g_cfg_field, g_race_field, g_fail_t, g_fail_x);
    return g_key && g_cfg_field && g_race_field && g_fail_x;
}

uint64_t q(uintptr_t a)
{
    uint64_t v = 0;
    return kizi::read(a, v) ? v : 0;
}

uint8_t u8(uintptr_t a, uint8_t dflt)
{
    uint8_t v = dflt;
    return kizi::read(a, v) ? v : dflt;
}

// The system object on the heap: a qword equal to the key, followed by a pointer to an object whose vtable is in
// the image and whose config is loaded.
uintptr_t find_system()
{
    uintptr_t found = 0;
    kizi::each_heap_chunk([&](uintptr_t base, const uint8_t *buf, size_t n) {
        auto v = reinterpret_cast<const uint64_t *>(buf);
        for (size_t i = 0; i + 1 < n / 8; i++) {
            if (v[i] != g_key)
                continue;
            uintptr_t obj = v[i + 1];
            if (obj > 0x10000 && kizi::in_image(q(obj)) && q(obj + g_cfg_field)) {
                found = obj;
                (void)base;
                return false;
            }
        }
        return true;
    });
    return found;
}

// --- config: Failures in every race length, full count --------------------------------------------------------
struct Cfg {
    uint32_t th;
    float table[13];
};
uintptr_t g_cfg_stock_at;
Cfg g_cfg_stock;
bool g_cfg_written;

void apply_config()
{
    uintptr_t sys = g_sys, cfg = sys ? q(sys + g_cfg_field) : 0;
    if (!cfg)
        return;
    if (cfg != g_cfg_stock_at) {                     // new config object: capture the game's values first
        Cfg c;
        if (!kizi::read(cfg + g_fail_t, c.th) || !kizi::read(cfg + g_fail_x, c.table, sizeof c.table))
            return;
        g_cfg_stock_at = cfg, g_cfg_stock = c, g_cfg_written = false;
        std::string t;
        for (float f : c.table)
            t += std::to_string(f).substr(0, 4) + " ";
        swofty::log("[canned] game's DNF config: min laps %u, race-length factors %s", c.th, t.c_str());
    }
    bool on = full_count.get();
    if (!on && !g_cfg_written)
        return;
    Cfg want = g_cfg_stock;
    if (on) {
        want.th = 0;
        for (float &f : want.table)
            f = 1.0f;
    }
    Cfg now;
    if (kizi::read(cfg + g_fail_t, now.th) && kizi::read(cfg + g_fail_x, now.table, sizeof now.table) &&
        memcmp(&now, &want, sizeof want) != 0 && kizi::write(cfg + g_fail_t, &want.th, 4) &&
        kizi::write(cfg + g_fail_x, want.table, sizeof want.table)) {
        g_cfg_written = on;
        swofty::log("[canned] DNF count %s", on ? "set for every race length (min laps 0, factors 1.0)"
                                                : "back to the game's race-length scaling");
    }
}

// --- race state ------------------------------------------------------------------------------------------------
constexpr uint32_t PARK = 250;           // a lap no race reaches: parked DNFs wait for a manual fire

struct Car {
    uintptr_t t;
    int idx;
    bool human;
    int lap;
    float frac;
};

uintptr_t race_state()
{
    uintptr_t sys = g_sys;
    return sys ? q(sys + g_race_field) : 0;
}

std::vector<Car> cars(uintptr_t race)
{
    std::vector<Car> out;
    uint64_t b = q(race + 0x198), e = q(race + 0x1a0);
    if (!b || e <= b || (e - b) / 16 > 40)
        return out;
    for (uint64_t p = b; p < e; p += 16) {
        uintptr_t t = q(p + 8);
        if (!t)
            continue;
        Car c{t, u8(t + 0x78, 0xff), u8(t + 0x88, 1) != 0, -1, 0};
        // completed laps / lap fraction, as the firing code reads them (both stored xor-ed)
        uintptr_t arr = q(q(t + 0x98) + 0x20), o = arr ? q(q(arr + 0x38) + c.idx * 8) : 0;
        uint16_t w1 = 0, w2 = 0;
        uint32_t f1 = 0, f2 = 0;
        if (o && kizi::read(o + 0x38, w1) && kizi::read(o + 0x40, w2) && kizi::read(o + 0x118, f1) &&
            kizi::read(o + 0x120, f2)) {
            c.lap = int16_t(w1 ^ w2);
            uint32_t f = f1 ^ f2;
            memcpy(&c.frac, &f, 4);
        }
        out.push_back(c);
    }
    return out;
}

struct Fail {
    uint8_t type, status;
    uint16_t pad;
    uint32_t lap;
    float arm;
};

bool fail_of(const Car &c, Fail &f) { return kizi::read(c.t + 0xa0, &f, sizeof f); }
bool waiting(const Fail &f) { return f.type != 7 && f.status == 0; }

double dist(const Car &c) { return c.lap + (c.frac >= 0 && c.frac <= 1 ? c.frac : 0); }

int position(const std::vector<Car> &all, const Car &c)
{
    int p = 1;
    for (auto &o : all)
        if (o.lap >= 0 && dist(o) > dist(c))
            p++;
    return p;
}

// The car's front wing object, or 0. Checks it looks like one (vtable in the image, a positive breaking damage).
uintptr_t wing_of(int idx)
{
    if (!g_vehicles || !g_wing_field || !g_set_wing || idx < 0 || idx >= 32)
        return 0;
    uintptr_t veh = q(g_vehicles + idx * 8), w = veh ? q(veh + g_wing_field) : 0;
    float brk = 0;
    if (!w || !kizi::in_image(q(w)) || !kizi::read(w + 0x38, brk) || !(brk > 0 && brk < 1e6f))
        return 0;
    return w;
}

// Damage one side of the wing (on top of what it has). Returns what was done, or "" if it failed.
std::string damage_wing(int idx)
{
    uintptr_t w = wing_of(idx);
    if (!w)
        return {};
    static std::mt19937 rng(GetTickCount() * 7);
    float brk = 0, l = 0, r = 0;
    kizi::read(w + 0x38, brk), kizi::read(w + 0x48, l), kizi::read(w + 0x4c, r);
    auto units = [&](float v) { return std::clamp(int(v / brk * 30 + 0.5f), 0, 30); };
    int cur[2] = {units(l), units(r)};
    std::string_view sev = wing_damage.get();
    if (sev == "random")
        sev = std::array<std::string_view, 3>{"light", "heavy", "broken"}[rng() % 3];
    int add = sev == "light" ? 6 + int(rng() % 7) : sev == "heavy" ? 15 + int(rng() % 8) : 30;
    int side = int(rng() % 2);                       // 0 left, 1 right
    cur[side] = std::min(30, cur[side] + add);
    g_set_wing(reinterpret_cast<void *>(w), cur[0] << 5 | cur[1]);
    swofty::log("[canned] front wing damage: car %d, %s side +%d/30 (%.*s) -> left %d right %d", idx,
                side ? "right" : "left", add, (int)sev.size(), sev.data(), cur[0], cur[1]);
    return (side ? "RIGHT " : "LEFT ") + std::string(sev == "broken" ? "BROKEN" : sev == "heavy" ? "HEAVY" : "LIGHT");
}

std::mutex g_lock;
uintptr_t g_session;                     // race state + first tracker: changes when a new session loads
DWORD g_session_at;
bool g_logged, g_placed;
std::set<uintptr_t> g_fired;             // trackers we fired this session (never parked again)
std::map<uintptr_t, uint16_t> g_status;  // last seen DNF type << 8 | status per tracker
std::map<uintptr_t, int> g_wing_plan;    // tracker -> completed laps at which its front wing fails (this session)

void say(const std::string &a, const std::string &b = "", const char *icon = "")
{
    swofty::log("[canned] %s%s%s", a.c_str(), b.empty() ? "" : " - ", b.c_str());
    osd::show(a, b, 3000, icon);
}

void fire()
{
    std::lock_guard<std::mutex> g(g_lock);
    uintptr_t race = race_state();
    auto all = race ? cars(race) : std::vector<Car>{};
    if (all.empty()) {
        say("NO RACE LOADED");
        Beep(300, 300);
        return;
    }
    std::string_view tgt = target.get();
    const Car *pick = nullptr;
    if (tgt == "ahead" || tgt == "behind") {
        const Car *me = nullptr;
        for (auto &c : all)
            if (c.human)
                me = &c;
        double best = 1e9;
        for (auto &c : all) {
            double d = me && c.lap >= 0 ? (dist(c) - dist(*me)) * (tgt == "ahead" ? 1 : -1) : -1;
            if (&c != me && !c.human && d > 0 && d < best)
                best = d, pick = &c;
        }
        if (!pick) {
            say("NO CAR " + std::string(tgt == "ahead" ? "AHEAD" : "BEHIND"));
            Beep(300, 300);
            return;
        }
        Fail f;
        if (fail_of(*pick, f) && !waiting(f)) {
            // hand a waiting DNF over from another car (only if this car has none rolled or used)
            bool moved = false;
            for (auto &c : all) {
                Fail s;
                if (&c == pick || c.human || !fail_of(c, s) || !waiting(s) || f.type != 7)
                    continue;
                moved = kizi::write(pick->t + 0xa0, &s, sizeof s) && kizi::write(c.t + 0xa0, &f, sizeof f);
                break;
            }
            if (!moved) {
                say("NO DNF LEFT TO FIRE", "MORE DNFS PER RACE: NEXT RACE");
                Beep(300, 300);
                return;
            }
        }
    } else {
        std::vector<const Car *> cand;
        for (auto &c : all) {
            Fail f;
            if (!c.human && fail_of(c, f) && waiting(f))
                cand.push_back(&c);
        }
        if (cand.empty()) {
            say("NO DNF LEFT TO FIRE", "MORE DNFS PER RACE: NEXT RACE");
            Beep(300, 300);
            return;
        }
        static std::mt19937 rng(GetTickCount());
        pick = cand[rng() % cand.size()];
    }
    uint32_t lap = uint32_t(std::max(0, pick->lap));
    float arm = 0.0f;
    if (!kizi::write(pick->t + 0xa8, &arm, 4) || !kizi::write(pick->t + 0xa4, &lap, 4))
        return;
    g_fired.insert(pick->t);
    say("DNF FIRED: CAR " + std::to_string(pick->idx) + " (P" + std::to_string(position(all, *pick)) + ")");
    Beep(900, 120);
}

// Race Control: damage the front wing of the target car (random AI car / ahead / behind) now.
void wing_now()
{
    std::lock_guard<std::mutex> g(g_lock);
    uintptr_t race = race_state();
    auto all = race ? cars(race) : std::vector<Car>{};
    if (all.empty() || !g_set_wing) {
        say(all.empty() ? "NO RACE LOADED" : "WING DAMAGE NOT AVAILABLE ON THIS BUILD");
        Beep(300, 300);
        return;
    }
    std::string_view tgt = target.get();
    const Car *me = nullptr, *pick = nullptr;
    for (auto &c : all)
        if (c.human)
            me = &c;
    std::vector<const Car *> cand;
    double best = 1e9;
    for (auto &c : all) {
        Fail f;
        if (c.human || c.lap < 0 || (fail_of(c, f) && f.type != 7 && f.status) || !wing_of(c.idx))
            continue;                                // skip humans and cars out of the race
        if (tgt == "random") {
            cand.push_back(&c);
            continue;
        }
        double d = me ? (dist(c) - dist(*me)) * (tgt == "ahead" ? 1 : -1) : -1;
        if (d > 0 && d < best)
            best = d, pick = &c;
    }
    if (tgt == "random" && !cand.empty()) {
        static std::mt19937 rng(GetTickCount() * 3);
        pick = cand[rng() % cand.size()];
    }
    if (!pick) {
        say(tgt == "random" ? "NO CAR FOR WING DAMAGE" : tgt == "ahead" ? "NO CAR AHEAD" : "NO CAR BEHIND");
        Beep(300, 300);
        return;
    }
    std::string how = damage_wing(pick->idx);
    if (how.empty()) {
        say("WING DAMAGE FAILED");
        Beep(300, 300);
        return;
    }
    say("FRONT WING: CAR " + std::to_string(pick->idx) + " (P" + std::to_string(position(all, *pick)) + ")", how);
    Beep(900, 120);
}

// Once a second: new session -> log the rolled DNFs; park waiting ones (timing "fired"); log DNFs as they happen.
// Laps in the race (0 if unknown).
int race_laps(uintptr_t race)
{
    if (!g_laps_a)
        return 0;
    uintptr_t sess = q(q(q(race + 8) + g_sess_a) + g_sess_b);
    uint32_t a = 0, b = 0;
    if (!sess || !kizi::read(sess + g_laps_a, a) || !kizi::read(sess + g_laps_b, b))
        return 0;
    int laps = int(a ^ b);
    return laps > 0 && laps < 200 ? laps : 0;
}

// Front wing failures for this race: how many from the option, each on a random AI car at a random lap between the
// second lap and the last but one.
void plan_wings(uintptr_t race, const std::vector<Car *> &ai, std::mt19937 &rng)
{
    g_wing_plan.clear();
    std::string_view opt = wing_failures.get();
    int laps = race_laps(race);
    if (opt == "off" || !g_set_wing || laps < 3 || ai.empty())
        return;
    int n = opt == "rare" ? int(rng() % 2) : opt == "sometimes" ? 1 + int(rng() % 2) : 2 + int(rng() % 3);
    std::vector<Car *> pool = ai;
    std::shuffle(pool.begin(), pool.end(), rng);
    std::string log;
    for (int i = 0; i < n && i < int(pool.size()); i++) {
        int lap = std::uniform_int_distribution<int>(1, laps - 2)(rng);
        g_wing_plan[pool[i]->t] = lap;
        log += " car " + std::to_string(pool[i]->idx) + " lap " + std::to_string(lap + 1);
    }
    swofty::log("[canned] front wing failures this race: %d%s", n, log.c_str());
}

// Once per race, right after the game rolled the DNFs: give them to random AI cars (the game's dice are the same on
// every restart) and move them to the laps the 'timing' setting asks for. Laps here are completed laps (on-screen
// lap N = N - 1), as the game counts them.
void place(uintptr_t race, std::vector<Car> &all)
{
    static std::mt19937 rng(GetTickCount());
    std::vector<Car *> ai;
    for (auto &c : all)
        if (!c.human)
            ai.push_back(&c);
    if (shuffle.get() && ai.size() > 1) {                // shuffle whole entries (waiting ones only)
        std::vector<Fail> f(ai.size());
        bool ok = true;
        for (size_t i = 0; i < ai.size(); i++)
            ok &= fail_of(*ai[i], f[i]) && (f[i].type == 7 || waiting(f[i]));
        if (ok) {
            std::shuffle(f.begin(), f.end(), rng);
            for (size_t i = 0; i < ai.size(); i++)
                kizi::write(ai[i]->t + 0xa0, &f[i], sizeof f[i]);
        }
    }
    plan_wings(race, ai, rng);
    std::string_view mode = timing.get();
    int laps = race_laps(race);
    if (mode == "game" || mode == "fired" || laps < 2)
        return;
    int last = std::max(1, laps - 1), third = std::max(1, laps / 3), lo = 1, hi = last;
    if (mode == "start")
        lo = 1, hi = third;
    else if (mode == "middle")
        lo = third, hi = 2 * third;
    else if (mode == "end")
        lo = 2 * third, hi = last;
    std::vector<Car *> dnf;
    for (auto *c : ai) {
        Fail f;
        if (fail_of(*c, f) && waiting(f))
            dnf.push_back(c);
    }
    std::vector<int> at;
    for (size_t i = 0; i < dnf.size(); i++)
        at.push_back(spread.get() == "even" && dnf.size() > 1
                         ? lo + int(i * (hi - lo) / (dnf.size() - 1))
                         : std::uniform_int_distribution<int>(lo, std::max(lo, hi))(rng));
    std::sort(at.begin(), at.end());
    for (size_t i = 0; i < dnf.size(); i++) {
        uint32_t lap = uint32_t(at[i]);
        kizi::write(dnf[i]->t + 0xa4, &lap, 4);
    }
}

void watch()
{
    std::lock_guard<std::mutex> g(g_lock);
    uintptr_t race = race_state();
    auto all = race ? cars(race) : std::vector<Car>{};
    uintptr_t sig = all.empty() ? 0 : race ^ (all[0].t << 1);
    if (sig != g_session) {
        g_session = sig, g_session_at = GetTickCount(), g_logged = false, g_placed = false;
        g_fired.clear(), g_status.clear(), g_wing_plan.clear();
    }
    if (!sig)
        return;
    bool park = timing.get() == "fired";
    if (!g_placed && GetTickCount() - g_session_at > 1000) {
        g_placed = true;
        place(race, all);
        all = cars(race);
    }
    for (auto &c : all) {
        auto it = g_wing_plan.find(c.t);
        if (it == g_wing_plan.end() || c.human || c.lap < it->second)
            continue;
        Fail f;
        bool out = fail_of(c, f) && f.type != 7 && f.status;  // retired already: no wing failure
        g_wing_plan.erase(it);
        if (out)
            continue;
        std::string how = damage_wing(c.idx);
        if (!how.empty())
            say("FRONT WING: CAR " + std::to_string(c.idx) + " (P" + std::to_string(position(all, c)) + ")", how);
    }
    std::string rolled;
    int n = 0;
    for (auto &c : all) {
        Fail f;
        if (c.human || !fail_of(c, f))
            continue;
        // any change of a car's DNF entry (type / status), logged raw while we learn the game's states
        uint16_t st = uint16_t(f.type << 8 | f.status);
        auto it = g_status.find(c.t);
        if (it != g_status.end() && it->second != st)
            swofty::log("[canned] DNF %s: car %d (P%d, lap %d) - type %d status %d -> type %d status %d",
                        f.status && !(it->second & 0xff) ? "happened" : "entry changed", c.idx, position(all, c),
                        c.lap + 1, it->second >> 8, it->second & 0xff, f.type, f.status);
        g_status[c.t] = st;
        if (f.type == 7)
            continue;
        if (!g_logged) {
            rolled += " car " + std::to_string(c.idx) + (f.lap >= PARK ? " (parked)" : " lap " + std::to_string(f.lap + 1));
            n++;
        }
        if (park && waiting(f) && f.lap < PARK && !g_fired.count(c.t)) {
            uint32_t p = PARK;
            kizi::write(c.t + 0xa4, &p, 4);
        }
    }
    if (!g_logged && GetTickCount() - g_session_at > 2000) {
        g_logged = true;
        swofty::log("[canned] race loaded (%d laps): %d DNF(s), timing %.*s%s:%s%s", race_laps(race), n,
                    (int)timing.get().size(), timing.get().data(), shuffle.get() ? ", random cars" : "",
                    rolled.empty() ? " none" : rolled.c_str(), park ? " - parked until fired" : "");
    }
}

// --- safety car --------------------------------------------------------------------------------------------------
// SafetyCarLogicSystem runs a state machine (Idle, Deploy, Group, Pacing, Return, VSC Deploy, ...). The system holds
// a vector of {allocator, transition*}; a transition is {vtable, name, allocator, conditions begin/end, count,
// target state}. Every condition keeps its result in a 2-byte slot (condition+0x10 points at it; 01 01 = passed).
// Idle_To_Deploy waits on three conditions; between incidents only the first (the deployment-points total) fails.
// Every frame the condition's update (vtable slot 2: push rbx; mov rdx,[rcx+10h]; mov rax,[rcx+18h] ...) moves each
// result byte to the "previous" byte, clears it and evaluates again, and the transition is checked right after.
// So a plain write gets wiped before the check (seen live: up to ~28 s of tries). Instead this condition object gets
// its own copy of its vtable with slot 2 wrapped: the game's update runs, then, while the hotkey's window is open,
// the result is set to passed. The game then deploys the safety car through its own logic on the next frame.
// Idle_To_VSC_Deploy works the same for the virtual safety car. The other conditions (the game's own limits, e.g. how
// many deployments a race allows) are left alone.
std::string read_str(uintptr_t a)
{
    char b[64] = {};
    if (!a || !kizi::in_image(a) || !kizi::read(a, b, sizeof b - 1))
        return {};
    return b;
}

uintptr_t find_transition(uintptr_t sys, const char *name)
{
    for (uintptr_t off = 0x10; off < 0x200; off += 8) {
        uint64_t b = q(sys + off), e = q(sys + off + 8);
        if (!b || e <= b || (e - b) % 0x10 || (e - b) / 0x10 > 128)
            continue;
        for (uint64_t p = b; p < e; p += 0x10) {
            uintptr_t tr = q(p + 8);
            if (tr && read_str(q(tr + 8)) == name)
                return tr;
        }
    }
    return 0;
}

uintptr_t g_sc_sys;

uintptr_t sc_system()
{
    if (g_sc_sys && find_transition(g_sc_sys, "Idle_To_Deploy"))
        return g_sc_sys;
    g_sc_sys = 0;
    kizi::each_heap_chunk([&](uintptr_t, const uint8_t *buf, size_t n) {
        auto v = reinterpret_cast<const uint64_t *>(buf);
        for (size_t i = 0; i + 1 < n / 8; i++) {
            uintptr_t obj = v[i + 1];
            if (v[i] == g_sc_key && obj > 0x10000 && kizi::in_image(q(obj)) && find_transition(obj, "Idle_To_Deploy")) {
                g_sc_sys = obj;
                return false;
            }
        }
        return true;
    });
    return g_sc_sys;
}

using Update = void (*)(void *);
struct Forced {
    uintptr_t obj;                       // the condition whose update is wrapped
    Update orig;                         // the game's update
    std::atomic<DWORD> until{0};         // GetTickCount() until which the result is forced to passed
};
Forced g_forced[2];                      // 0 = safety car, 1 = virtual safety car

template <int K> void forced_update(void *self)
{
    Forced &f = g_forced[K];
    f.orig(self);
    if (reinterpret_cast<uintptr_t>(self) != f.obj || int(f.until - GetTickCount()) <= 0)
        return;
    auto p = *reinterpret_cast<uint8_t **>(static_cast<uint8_t *>(self) + 0x10),
         e = *reinterpret_cast<uint8_t **>(static_cast<uint8_t *>(self) + 0x18);
    for (; p && p < e; p += 2)
        *p = 1;
}

// Give `cond` a vtable copy whose slot 2 is forced_update<K>. Returns false if slot 2 is not the update we know.
bool wrap(int k, uintptr_t cond)
{
    static const Update hooks[2] = {forced_update<0>, forced_update<1>};
    Forced &f = g_forced[k];
    uintptr_t vt = q(cond);
    if (f.obj == cond && vt && q(vt + 16) == reinterpret_cast<uintptr_t>(hooks[k]))
        return true;                                         // already wrapped
    uintptr_t upd = vt && kizi::in_image(vt) ? q(vt + 16) : 0;
    static const uint8_t prologue[] = {0x53, 0x48, 0x8B, 0x51, 0x10, 0x48, 0x8B, 0x41, 0x18};
    uint8_t got[sizeof prologue] = {};
    if (!upd || !kizi::in_image(upd) || !kizi::read(upd, got, sizeof got) || memcmp(got, prologue, sizeof got))
        return false;
    auto copy = new uint64_t[16];                            // kept for the life of the game (the object uses it)
    if (!kizi::read(vt, copy, 16 * 8))
        return false;
    f.orig = reinterpret_cast<Update>(upd);
    f.obj = cond;
    copy[2] = reinterpret_cast<uint64_t>(hooks[k]);
    uint64_t nv = reinterpret_cast<uint64_t>(copy);
    return kizi::write(cond, &nv, 8);
}

void safety_car(bool vsc)
{
    const char *what = vsc ? "VIRTUAL SAFETY CAR" : "SAFETY CAR";
    uintptr_t sys = g_sc_key ? sc_system() : 0;
    uintptr_t tr = sys ? find_transition(sys, vsc ? "Idle_To_VSC_Deploy" : "Idle_To_Deploy") : 0;
    uint64_t b = tr ? q(tr + 0x18) : 0, e = tr ? q(tr + 0x20) : 0;
    uintptr_t cond = b && e > b ? q(b) : 0;
    if (!cond || !q(cond + 0x10)) {
        say(std::string("NO ") + what, "SAFETY CAR OFF IN THIS SESSION?");
        Beep(300, 300);
        return;
    }
    if (!wrap(vsc, cond)) {
        say(std::string("NO ") + what, "GAME CODE NOT RECOGNISED");
        swofty::log("[canned] safety car: the condition's update is not the one we know - hotkey inactive");
        Beep(300, 300);
        return;
    }
    std::string others;
    for (uint64_t p = b + 8; p < e; p += 8) {
        uint8_t r[2] = {};
        kizi::read(q(q(p) + 0x10), r, 2);
        others += r[0] || r[1] ? "" : " (a game limit is not met yet)";
    }
    g_forced[vsc].until = GetTickCount() + 1500;
    say(std::string(what) + " CALLED", others.empty() ? "" : "MAY NOT COME OUT: GAME LIMIT",
        vsc ? "virtual_safety_car" : "safety_car");
    Beep(1200, 120);
    swofty::log("[canned] %s called%s", vsc ? "VSC" : "safety car", others.c_str());
}

// --- Race Control panel: one key opens a small menu of the actions above ------------------------------------------
// F8 (keyboard) or holding the pad's View button opens / closes it; Up / Down (arrows, d-pad) choose, Enter / A runs,
// Esc / B closes. Drawn with the overlay (the manifest turns it on). The game still sees the
// d-pad / A while the panel is open.
struct MenuItem {
    const char *label;
    void (*run)();
};
const MenuItem MENU[] = {
    {"SAFETY CAR", [] { safety_car(false); }},
    {"VIRTUAL SAFETY CAR", [] { safety_car(true); }},
    {"DNF", [] { fire(); }},                     // label shows the target (random / ahead / behind)
    {"FRONT WING DAMAGE", [] { wing_now(); }},   // same target
    {"CLOSE", nullptr},
};
constexpr int MENU_N = sizeof MENU / sizeof MENU[0];
std::atomic<bool> g_menu_open{false};
std::atomic<int> g_menu_sel{0};
bool g_menu_drawn;                       // the overlay is available

void paint_menu(SwoftyPaint *p, void *)
{
    if (!g_menu_open)
        return;
    float w = 0, h = 0;
    swofty::overlay::size(p, &w, &h);
    if (w < 100 || h < 100)
        return;
    float px = h / 200 > 3 ? h / 200 : 3, line = 11 * px;
    float px2 = px * 0.6f;
    float bw = 30 * 6 * px, bh = line * (MENU_N + 1) + 6 * px + 2 * (9 * px2);
    float bx = w * 0.04f, by = (h - bh) / 2;
    swofty::overlay::rect(p, bx, by, bw, bh, 0x000000d0);
    swofty::overlay::rect_outline(p, bx, by, bw, bh, px / 2, 0xe10600ffu);
    osd::draw_text(p, bx + 4 * px, by + 3 * px, px, 0xe10600ffu, "RACE CONTROL");
    int sel = g_menu_sel;
    for (int i = 0; i < MENU_N; i++) {
        float y = by + 3 * px + line * (i + 1);
        if (i == sel)
            swofty::overlay::rect(p, bx + 2 * px, y - 2 * px, bw - 4 * px, line - px, 0xffffff30);
        std::string label = MENU[i].label;
        if (i == 2 || i == 3) {
            std::string_view t = target.get();
            label += t == "ahead" ? " - CAR AHEAD" : t == "behind" ? " - CAR BEHIND" : " - RANDOM CAR";
        }
        osd::draw_text(p, bx + 4 * px, y, px, i == sel ? 0xffffffffu : 0xb4b4b4ffu,
                       std::string(i == sel ? "> " : "  ") + label);
    }
    float hy = by + 3 * px + line * (MENU_N + 1);
    osd::draw_text(p, bx + 4 * px, hy, px2, 0x969696ffu, "UP/DOWN OR D-PAD: CHOOSE");
    osd::draw_text(p, bx + 4 * px, hy + 9 * px2, px2, 0x969696ffu, "ENTER OR A: RUN   ESC OR B: CLOSE");
}

using XInputGetStateFn = DWORD(WINAPI *)(DWORD, void *);
XInputGetStateFn g_xinput;

uint16_t pad_buttons()
{
    struct {
        DWORD packet;
        uint16_t buttons;
        uint8_t lt, rt;
        int16_t lx, ly, rx, ry;
    } s{};
    uint16_t b = 0;
    for (DWORD i = 0; g_xinput && i < 4; i++)
        if (g_xinput(i, &s) == ERROR_SUCCESS)
            b |= s.buttons;
    return b;
}

// Called every 50 ms from the worker.
void menu_tick()
{
    enum : uint16_t { UP = 0x1, DOWN = 0x2, VIEW = 0x20, A = 0x1000, B = 0x2000 };
    static uint16_t last_pad;
    static bool last_keys[5];
    static DWORD view_since;
    uint16_t pad = pad_buttons();
    auto key = [](int vk) { return (GetAsyncKeyState(vk) & 0x8000) != 0; };
    bool keys[5] = {key(VK_F8), key(VK_UP), key(VK_DOWN), key(VK_RETURN), key(VK_ESCAPE)};
    auto pressed = [&](int k) { return keys[k] && !last_keys[k]; };
    auto pad_pressed = [&](uint16_t m) { return (pad & m) && !(last_pad & m); };
    bool toggle = pressed(0);
    if (pad & VIEW) {                                // hold View for 0.6 s
        if (!view_since)
            view_since = GetTickCount();
        else if (view_since != 1 && GetTickCount() - view_since > 600)
            toggle = true, view_since = 1;          // once per hold
    } else {
        view_since = 0;
    }
    if (toggle) {
        if (!g_menu_drawn) {
            say("RACE CONTROL PANEL NOT AVAILABLE", "USE CTRL+F11 (DNF) OR CTRL+F12 (SAFETY CAR)");
        } else {
            g_menu_open = !g_menu_open;
            g_menu_sel = 0;
            Beep(g_menu_open ? 1100 : 700, 60);
        }
    } else if (g_menu_open) {
        int sel = g_menu_sel;
        if (pressed(1) || pad_pressed(UP))
            g_menu_sel = (sel + MENU_N - 1) % MENU_N;
        if (pressed(2) || pad_pressed(DOWN))
            g_menu_sel = (sel + 1) % MENU_N;
        if (pressed(4) || pad_pressed(B))
            g_menu_open = false;
        if (pressed(3) || pad_pressed(A)) {
            g_menu_open = false;
            if (MENU[sel].run)
                MENU[sel].run();
        }
    }
    memcpy(last_keys, keys, sizeof keys);
    last_pad = pad;
}

void worker()
{
    if (HMODULE x = LoadLibraryW(L"xinput1_4.dll"))
        g_xinput = reinterpret_cast<XInputGetStateFn>(reinterpret_cast<void *>(GetProcAddress(x, "XInputGetState")));
    if (!resolve()) {
        swofty::log("[canned] canned-events code not found on this game build - addon inactive");
        return;
    }
    for (int tick = 0;; tick++) {
        Sleep(50);
        if (!g_sys && tick % 200 == 0) {             // every 10 s until the system exists
            if (uintptr_t s = find_system()) {
                g_sys = s;
                swofty::log("[canned] canned-events system found");
            }
        }
        menu_tick();
        if (!g_menu_drawn) {                         // no overlay (official Swofty): the panel can't show, use hotkeys
            static bool down_dnf, down_sc;
            bool ctrl = GetAsyncKeyState(VK_CONTROL) & 0x8000;
            bool dnf = ctrl && (GetAsyncKeyState(VK_F11) & 0x8000), sc = ctrl && (GetAsyncKeyState(VK_F12) & 0x8000);
            if (dnf && !down_dnf && g_sys)
                fire();
            if (sc && !down_sc)
                safety_car(GetAsyncKeyState(VK_SHIFT) & 0x8000);
            down_dnf = dnf, down_sc = sc;
        }
        if (!g_sys)
            continue;
        if (tick % 20 == 0) {
            apply_config();
            watch();
        }
    }
}

}  // namespace

SWOFTY_ON_CHANGE(full_count, bool)
{
    if (g_sys)
        apply_config();
}

SWOFTY_ON_CHANGE(osd_message, bool on)
{
    osd::enabled = on;
}

SWOFTY_ON_LOAD
{
    osd::enabled = osd_message.get();
    {
        bool box = osd::start();
        swofty::log("[canned] on-screen messages: %s", swofty::hud::available() ? "game race notification" : box ? "box on screen" : "not available on this launcher (beeps only)");
    }
    g_menu_drawn = swofty::overlay::available() && swofty::overlay::on_paint(paint_menu) == swofty::overlay::Result::ok;
    swofty::log("[canned] Race Control panel %s", g_menu_drawn ? "ready (F8 or hold the pad's View button)"
                : "not available on this PC (the overlay did not start, for example with frame generation on) - use the hotkeys: Ctrl+F11 DNF, Ctrl+F12 safety car, "
                  "Ctrl+Shift+F12 VSC");
    swofty::log("[canned] timing %.*s, target %.*s, full count %s; F8 opens Race Control", (int)timing.get().size(),
                timing.get().data(), (int)target.get().size(), target.get().data(), full_count.get() ? "on" : "off");
    std::thread(worker).detach();
}

SWOFTY_ADDON()

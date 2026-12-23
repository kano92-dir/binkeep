// Bridge between Ghidra's C++ decompiler and binkeep.
// One Program is open at a time. JavaScript adds memory, names and C
// declarations, then asks for functions by address. Nothing here touches
// files or the network.
#include "libdecomp.hh"
#include "printc.hh"
#include "sleigh_arch.hh"
#include "inject_sleigh.hh"
#include "grammar.hh"
#include <math.h>
#include <algorithm>
#include "emulate.hh"
#include <emscripten/emscripten.h>
#include <cstring>
#include <sstream>

using namespace ghidra;

namespace {

struct Chunk { uintb va; vector<uint1> data; bool readonly; };

class MemImage : public LoadImage {
public:
  vector<Chunk> chunks;
  AddrSpace *space = nullptr;
  MemImage() : LoadImage("memory") {}
  void loadFill(uint1 *ptr, int4 size, const Address &addr) override {
    memset(ptr, 0, size);
    if (addr.getSpace() != space) throw DataUnavailError("Not program memory");
    uintb start = addr.getOffset();
    bool hit = false;
    for (const Chunk &c : chunks) {
      uintb cend = c.va + c.data.size(), end = start + size;
      uintb lo = max(start, c.va), hi = min(end, cend);
      if (lo >= hi) continue;
      memcpy(ptr + (lo - start), c.data.data() + (lo - c.va), hi - lo);
      hit = true;
    }
    if (!hit) {
      ostringstream s;
      s << "No file data at 0x" << hex << start;
      throw DataUnavailError(s.str());
    }
  }
  void getReadonly(RangeList &list) const override {
    for (const Chunk &c : chunks)
      if (c.readonly && !c.data.empty()) list.insertRange(space, c.va, c.va + c.data.size() - 1);
  }
  string getArchType(void) const override { return "binkeep"; }
  void adjustVma(long) override {}
};

class MemSleigh : public Sleigh {
  const string &sla;
public:
  MemSleigh(LoadImage *ld, ContextDatabase *c, const string &s) : Sleigh(ld, c), sla(s) {}
  void initialize(DocumentStorage &store) override {
    // Sleigh::initialize only reads the .sla from a path, so hand it one in
    // Emscripten's in-memory file system.
    FILE *f = fopen("/cpu.sla", "wb");
    if (!f) throw LowlevelError("Could not stage the processor table");
    fwrite(sla.data(), 1, sla.size(), f);
    fclose(f);
    Sleigh::initialize(store);
    remove("/cpu.sla");
  }
};

class Program : public SleighArchitecture {
  string sla, pspec, cspec;
  MemImage *image;
public:
  ostringstream log;
  uintb nextExtern = 0;
  Program(MemImage *img, string s, string p, string c)
    : SleighArchitecture("binkeep", "default", &log), sla(move(s)), pspec(move(p)), cspec(move(c)), image(img) {}
  void buildLoader(DocumentStorage &) override { loader = image; }
  void resolveArchitecture(void) override { archid = "binkeep"; }
  void buildSpecFile(DocumentStorage &store) override {
    for (const string &text : { pspec, cspec, string("<sleigh>/cpu.sla</sleigh>") }) {
      istringstream s(text);
      store.registerTag(store.parseDocument(s)->getRoot());
    }
  }
  Translate *buildTranslator(DocumentStorage &) override { return new MemSleigh(loader, context, sla); }
  void modifySpaces(Translate *) override {}
  void postSpecFile(void) override { image->space = getDefaultCodeSpace(); Architecture::postSpecFile(); }
  void buildCoreTypes(DocumentStorage &) override {
    types->setCoreType("void", 1, TYPE_VOID, false);
    types->setCoreType("bool", 1, TYPE_BOOL, false);
    types->setCoreType("byte", 1, TYPE_UINT, false);
    types->setCoreType("ushort", 2, TYPE_UINT, false);
    types->setCoreType("uint", 4, TYPE_UINT, false);
    types->setCoreType("ulonglong", 8, TYPE_UINT, false);
    types->setCoreType("sbyte", 1, TYPE_INT, false);
    types->setCoreType("short", 2, TYPE_INT, false);
    types->setCoreType("int", 4, TYPE_INT, false);
    types->setCoreType("longlong", 8, TYPE_INT, false);
    types->setCoreType("float", 4, TYPE_FLOAT, false);
    types->setCoreType("double", 8, TYPE_FLOAT, false);
    types->setCoreType("float10", 10, TYPE_FLOAT, false);
    types->setCoreType("float16", 16, TYPE_FLOAT, false);
    types->setCoreType("undefined", 1, TYPE_UNKNOWN, false);
    types->setCoreType("undefined2", 2, TYPE_UNKNOWN, false);
    types->setCoreType("undefined4", 4, TYPE_UNKNOWN, false);
    types->setCoreType("undefined8", 8, TYPE_UNKNOWN, false);
    types->setCoreType("code", 1, TYPE_CODE, false);
    types->setCoreType("char", 1, TYPE_INT, true);
    types->setCoreType("wchar_t", 2, TYPE_INT, true);
    types->setCoreType("wchar32", 4, TYPE_INT, true);
    types->cacheCoreTypes();
  }
  void printWarning(const string &m) const override {
    if (const_cast<ostringstream &>(log).tellp() < 65536) const_cast<ostringstream &>(log) << m << '\n';
  }
  string getDescription(void) const override { return "binkeep"; }
  Address at(double va) const { return Address(getDefaultCodeSpace(), (uintb)va); }
  Scope *global() const { return symboltab->getGlobalScope(); }
};

MemImage *pending = nullptr;
Program *prog = nullptr;
string answer;

const char *reply(const string &s) { answer = s; return answer.c_str(); }

template <class F> const char *guarded(F f) {
  try { return reply(f()); }
  catch (LowlevelError &e) { return reply("!" + e.explain); }
  catch (DecoderError &e) { return reply("!" + e.explain); }
  catch (std::exception &e) { return reply(string("!") + e.what()); }
  catch (...) { return reply("!Unknown engine error"); }
}

// ---------- Emulator ----------
// Runs machine code one instruction at a time on a private copy of the
// program's memory. It has no operating system: JavaScript stops it at chosen
// addresses (imports, the return address) and acts for the missing part.

class Pages : public MemoryPageOverlay {
public:
  map<uintb, uintb> written; // start -> end, merged when they touch
  bool recording = false;
  using MemoryPageOverlay::MemoryPageOverlay;
  void note(uintb at, int4 n) {
    if (!recording || written.size() > 20000) return;
    uintb lo = at, hi = at + n;
    auto it = written.upper_bound(lo);
    if (it != written.begin()) { auto p = prev(it); if (p->second >= lo) { lo = p->first; hi = max(hi, p->second); it = written.erase(p); } }
    while (it != written.end() && it->first <= hi) { hi = max(hi, it->second); it = written.erase(it); }
    written[lo] = hi;
  }
};

#include "wide.h"

class Cpu : public EmulatePcodeCache {
  Pages *ram;
  AddrSpace *space;
protected:
  Wide load(AddrSpace *spc, uintb off, int4 n) const {
    Wide w;
    if (n > 64) throw LowlevelError("Value too wide to emulate");
    if (spc->getType() == IPTR_CONSTANT) { w.put(0, 8, off); return w; }
    memstate->getChunk(w.b, spc, off, n);
    if (spc->isBigEndian()) std::reverse(w.b, w.b + n);
    return w;
  }
  void save(AddrSpace *spc, uintb off, int4 n, Wide w) {
    if (n > 64) throw LowlevelError("Value too wide to emulate");
    if (spc->isBigEndian()) std::reverse(w.b, w.b + n);
    memstate->setChunk(w.b, spc, off, n);
  }
  Wide load(const VarnodeData *v) const { return load(v->space, v->offset, v->size); }
  void save(const VarnodeData *v, const Wide &w) { save(v->space, v->offset, v->size, w); }
  bool special(const VarnodeData *b) {
    const VarnodeData *o = currentOp->getOutput(), *a = currentOp->getInput(0);
    const OpCode op = currentBehave->getOpcode();
    const bool isFloat = op >= CPUI_FLOAT_EQUAL && op <= CPUI_FLOAT_ROUND;
    const auto odd = [&](const VarnodeData *v) { return v && (isFloat ? v->size != 4 && v->size != 8 && v->size != 1 : v->size > 8); };
    if (!odd(o) && !odd(a) && !odd(b)) return false;
    Wide r, x = load(a), y = b ? load(b) : Wide();
    if (!(isFloat ? floatOp : wideOp)(op, r, o->size, x, a->size, y, b ? b->size : 0)) throw LowlevelError("Operation without emulation");
    save(o, r);
    return true;
  }
  void executeUnary(void) override { if (!special(nullptr)) EmulatePcodeCache::executeUnary(); }
  void executeBinary(void) override { if (!special(currentOp->getInput(1))) EmulatePcodeCache::executeBinary(); }
  void executeLoad(void) override {
    const VarnodeData *o = currentOp->getOutput();
    if (o->size <= 8) { EmulatePcodeCache::executeLoad(); return; }
    AddrSpace *spc = currentOp->getInput(0)->getSpaceFromConst();
    save(o, load(spc, AddrSpace::addressToByte(memstate->getValue(currentOp->getInput(1)), spc->getWordSize()), o->size));
  }
  void executeStore(void) override {
    AddrSpace *spc = currentOp->getInput(0)->getSpaceFromConst();
    if (spc == space) {
      uintb off = memstate->getValue(currentOp->getInput(1));
      ram->note(AddrSpace::addressToByte(off, spc->getWordSize()), currentOp->getInput(2)->size);
    }
    const VarnodeData *v = currentOp->getInput(2);
    if (v->size > 8) save(spc, AddrSpace::addressToByte(memstate->getValue(currentOp->getInput(1)), spc->getWordSize()), v->size, load(v));
    else EmulatePcodeCache::executeStore();
  }
  void executeCallother(void) override {
    // Special instructions (locks, fences, hints) have no effect here.
    // One with a result cannot be guessed.
    const VarnodeData *o = currentOp->getOutput();
    if (o != (VarnodeData *)0) {
      vector<Wide> in;
      vector<int> size;
      for (int4 i = 1; i < currentOp->numInput(); i++) { in.push_back(load(currentOp->getInput(i))); size.push_back(currentOp->getInput(i)->size); }
      const string f = name(currentOp->getInput(0)->offset);
      Wide r;
      if (!namedOp(f, r, o->size, in, size)) throw LowlevelError("Special instruction without emulation: " + f);
      save(o, r);
    }
    fallthruOp();
  }
  vector<string> names;
  string name(uintb i) { if (names.empty()) prog->translate->getUserOpNames(names); return i < names.size() ? names[i] : "?"; }
public:
  Cpu(Translate *t, MemoryState *s, BreakTable *b, Pages *r) : EmulatePcodeCache(t, s, b), ram(r), space(t->getDefaultCodeSpace()) {}
};

struct Machine {
  MemoryImage file;
  Pages ram;
  MemoryHashOverlay regs, temps;
  MemoryState state;
  BreakTableCallBack breaks;
  Cpu cpu;
  uint8_t steps = 0;
  Machine(Translate *t, LoadImage *img)
    : file(t->getDefaultCodeSpace(), 8, 4096, img), ram(t->getDefaultCodeSpace(), 8, 4096, &file),
      regs(t->getSpaceByName("register"), 8, 4096, 4096, nullptr), temps(t->getUniqueSpace(), 8, 4096, 4096, nullptr),
      state(t), breaks(t), cpu(t, &state, &breaks, &ram) {
    state.setMemoryBank(&ram); state.setMemoryBank(&regs); state.setMemoryBank(&temps);
  }
};
Machine *machine = nullptr;
set<uintb> stops;

} // namespace

// Every function returns "" or a result, or a message that starts with "!".
extern "C" {

EMSCRIPTEN_KEEPALIVE void bk_init() { startDecompilerLibrary((const char *)nullptr); }

EMSCRIPTEN_KEEPALIVE void bk_chunk(double va, const uint8_t *data, int size, int readonly) {
  if (!pending) pending = new MemImage();
  pending->chunks.push_back({ (uintb)va, vector<uint1>(data, data + size), readonly != 0 });
}

EMSCRIPTEN_KEEPALIVE const char *bk_open(const uint8_t *sla, int slaSize, const char *pspec, const char *cspec, double externBase, int foldConstants) {
  return guarded([&]() -> string {
    if (prog) throw LowlevelError("A program is already open");
    if (!pending) throw LowlevelError("No program memory");
    prog = new Program(pending, string((const char *)sla, slaSize), pspec, cspec);
    pending = nullptr;
    DocumentStorage store;
    prog->init(store);
    prog->nextExtern = (uintb)externBase;
    prog->max_instructions = 40000;
    prog->readonlypropagate = foldConstants != 0;
    prog->split_datatype_config = OptionSplitDatatypes::option_struct;
    prog->print->setMarkup(true);
    prog->print->setMaxLineSize(110);
    return "";
  });
}

EMSCRIPTEN_KEEPALIVE const char *bk_function(double va, const char *name) {
  return guarded([&]() -> string {
    if (!prog->global()->queryFunction(prog->at(va))) prog->global()->addFunction(prog->at(va), name);
    return "";
  });
}

// An import: calls through the pointer at `slot` become direct calls to `name`.
EMSCRIPTEN_KEEPALIVE const char *bk_import(double slot, const char *name) {
  return guarded([&]() -> string {
    Funcdata *fd = prog->global()->queryFunction(string(name));
    Address target = fd ? fd->getAddress() : prog->at((double)prog->nextExtern);
    if (!fd) {
      prog->global()->addFunction(target, name);
      prog->nextExtern += 16;
    }
    prog->global()->addExternalRef(prog->at(slot), target, string("imp_") + name);
    return "";
  });
}

EMSCRIPTEN_KEEPALIVE const char *bk_string(double va, int chars, int wide, const char *name) {
  return guarded([&]() -> string {
    Datatype *c = prog->types->findByName(wide ? "wchar_t" : "char");
    Datatype *arr = prog->types->getTypeArray(chars, c);
    Symbol *sym = prog->global()->addSymbol(name, arr, prog->at(va), Address())->getSymbol();
    prog->global()->setAttribute(sym, Varnode::typelock | Varnode::namelock | Varnode::readonly);
    return "";
  });
}

EMSCRIPTEN_KEEPALIVE const char *bk_declare(const char *text) {
  return guarded([&]() -> string {
    istringstream s(text);
    parse_C(prog, s);
    return "";
  });
}

EMSCRIPTEN_KEEPALIVE const char *bk_noreturn(const char *name) {
  return guarded([&]() -> string {
    Funcdata *fd = prog->global()->queryFunction(string(name));
    if (fd) fd->getFuncProto().setNoReturn(true);
    return "";
  });
}

EMSCRIPTEN_KEEPALIVE const char *bk_decompile(double va) {
  return guarded([&]() -> string {
    Funcdata *fd = prog->global()->queryFunction(prog->at(va));
    if (!fd) throw LowlevelError("No function at this address");
    prog->log.str("");
    prog->clearAnalysis(fd);
    ostringstream out;
    try {
      Action *act = prog->allacts.getCurrent();
      act->reset(*fd);
      if (act->perform(*fd) < 0) throw LowlevelError("Analysis did not finish");
      prog->print->setOutputStream(&out);
      prog->print->setPackedOutput(false); // XML text; must follow setOutputStream
      prog->print->docFunction(fd);
      out << '\x01';
      for (auto it = fd->beginOpAll(); it != fd->endOpAll(); ++it) {
        const PcodeOp *op = (*it).second;
        if (op->getAddr().getSpace() == prog->getDefaultCodeSpace())
          out << hex << op->getTime() << ':' << op->getAddr().getOffset() << ' ';
      }
    } catch (...) {
      prog->print->clear();
      prog->clearAnalysis(fd);
      throw;
    }
    prog->clearAnalysis(fd);
    return out.str();
  });
}

// A processor mode (such as ARM or Thumb) for a stretch of code.
EMSCRIPTEN_KEEPALIVE const char *bk_context(const char *name, double lo, double hi, int value) {
  return guarded([&]() -> string {
    prog->context->setVariableRegion(name, prog->at(lo), prog->at(hi), value);
    return "";
  });
}

// A register whose value is known when the code from lo to hi runs.
EMSCRIPTEN_KEEPALIVE const char *bk_track(const char *reg, double lo, double hi, double value) {
  return guarded([&]() -> string {
    TrackedContext t;
    t.loc = prog->translate->getRegister(reg);
    t.val = (uintb)value;
    TrackedSet all = prog->context->getTrackedDefault();
    all.push_back(t);
    prog->context->createSet(prog->at(lo), prog->at(hi)) = all;
    return "";
  });
}

EMSCRIPTEN_KEEPALIVE const char *bk_emu_new() {
  return guarded([&]() -> string {
    if (!prog) throw LowlevelError("No program is open");
    delete machine;
    stops.clear();
    machine = nullptr;
    machine = new Machine(const_cast<Translate *>(prog->translate), prog->loader);
    return "";
  });
}
EMSCRIPTEN_KEEPALIVE void bk_emu_stop(double va) { stops.insert((uintb)va); }
EMSCRIPTEN_KEEPALIVE void bk_emu_record(int on) { if (machine) machine->ram.recording = on != 0; }
EMSCRIPTEN_KEEPALIVE const char *bk_emu_set(const char *reg, const char *hexval) {
  return guarded([&]() -> string { machine->state.setValue(string(reg), strtoull(hexval, nullptr, 16)); return ""; });
}
EMSCRIPTEN_KEEPALIVE const char *bk_emu_get(const char *reg) {
  return guarded([&]() -> string { ostringstream o; o << hex << machine->state.getValue(string(reg)); return o.str(); });
}
EMSCRIPTEN_KEEPALIVE const char *bk_emu_write(double va, const uint8_t *data, int n) {
  return guarded([&]() -> string { machine->state.setChunk(data, prog->getDefaultCodeSpace(), (uintb)va, n); machine->ram.note((uintb)va, n); return ""; });
}
EMSCRIPTEN_KEEPALIVE const char *bk_emu_read(double va, uint8_t *data, int n) {
  return guarded([&]() -> string { machine->state.getChunk(data, prog->getDefaultCodeSpace(), (uintb)va, n); return ""; });
}
// Runs from `va` (or from where it stopped, when negative) until a stop address
// or the step limit. Answers "<address> <steps done>" in hex.
EMSCRIPTEN_KEEPALIVE const char *bk_emu_run(double va, int limit) {
  int done = 0;
  uintb at = 0;
  const char *r = guarded([&]() -> string {
    if (!machine) throw LowlevelError("The emulator is not started");
    if (va >= 0) machine->cpu.setExecuteAddress(prog->at(va));
    machine->cpu.setHalt(false);
    for (; done < limit; done++) {
      at = machine->cpu.getExecuteAddress().getOffset();
      if (done && stops.count(at)) break;
      machine->cpu.executeInstruction();
    }
    ostringstream o;
    o << hex << machine->cpu.getExecuteAddress().getOffset() << ' ' << done;
    return o.str();
  });
  if (*r != '!') return r;
  ostringstream o;
  o << "? " << hex << at << ' ' << done << ' ' << (r + 1);
  return reply(o.str());
}
EMSCRIPTEN_KEEPALIVE const char *bk_emu_written() {
  return guarded([&]() -> string { ostringstream o; o << hex; for (auto &w : machine->ram.written) o << w.first << '-' << w.second << ' '; return o.str(); });
}

}

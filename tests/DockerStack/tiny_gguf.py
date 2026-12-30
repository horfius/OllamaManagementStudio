"""Writes a minimal random llama model, so the container test needs no model download."""
import random, struct, sys

EMBD, HEADS, FF, CTX = 32, 2, 64, 256
tokens = ["<unk>", "<s>", "</s>"] + [f"<0x{b:02X}>" for b in range(256)] + ["\u2581"] + [chr(c) for c in range(97, 123)]
types = [2, 3, 3] + [6] * 256 + [1] * 27
vocab = len(tokens)
rng = random.Random(1)

def s(text):
    raw = text.encode()
    return struct.pack("<Q", len(raw)) + raw

def kv(key, kind, value):
    if kind == "str": return s(key) + struct.pack("<I", 8) + s(value)
    if kind == "u32": return s(key) + struct.pack("<II", 4, value)
    if kind == "f32": return s(key) + struct.pack("<If", 6, value)
    if kind == "strs": return s(key) + struct.pack("<IIQ", 9, 8, len(value)) + b"".join(map(s, value))
    if kind == "f32s": return s(key) + struct.pack(f"<IIQ{len(value)}f", 9, 6, len(value), *value)
    if kind == "i32s": return s(key) + struct.pack(f"<IIQ{len(value)}i", 9, 5, len(value), *value)

meta = [
    kv("general.architecture", "str", "llama"), kv("general.name", "str", "tiny"), kv("general.file_type", "u32", 0),
    kv("llama.block_count", "u32", 1), kv("llama.context_length", "u32", CTX), kv("llama.embedding_length", "u32", EMBD),
    kv("llama.feed_forward_length", "u32", FF), kv("llama.attention.head_count", "u32", HEADS), kv("llama.attention.head_count_kv", "u32", HEADS),
    kv("llama.rope.dimension_count", "u32", EMBD // HEADS), kv("llama.vocab_size", "u32", vocab),
    kv("llama.attention.layer_norm_rms_epsilon", "f32", 1e-5),
    kv("tokenizer.ggml.model", "str", "llama"), kv("tokenizer.ggml.tokens", "strs", tokens),
    kv("tokenizer.ggml.scores", "f32s", [0.0] * vocab), kv("tokenizer.ggml.token_type", "i32s", types),
    kv("tokenizer.ggml.unknown_token_id", "u32", 0), kv("tokenizer.ggml.bos_token_id", "u32", 1), kv("tokenizer.ggml.eos_token_id", "u32", 2),
]
shapes = [("token_embd.weight", (EMBD, vocab)), ("output_norm.weight", (EMBD,)), ("output.weight", (EMBD, vocab)),
          ("blk.0.attn_norm.weight", (EMBD,)), ("blk.0.ffn_norm.weight", (EMBD,))]
shapes += [(f"blk.0.attn_{n}.weight", (EMBD, EMBD)) for n in ("q", "k", "v", "output")]
shapes += [("blk.0.ffn_gate.weight", (EMBD, FF)), ("blk.0.ffn_up.weight", (EMBD, FF)), ("blk.0.ffn_down.weight", (FF, EMBD))]

infos, data = b"", b""
for name, shape in shapes:
    count = 1
    for d in shape: count *= d
    infos += s(name) + struct.pack("<I", len(shape)) + struct.pack(f"<{len(shape)}Q", *shape) + struct.pack("<IQ", 0, len(data))
    data += struct.pack(f"<{count}f", *([1.0] * count if len(shape) == 1 else [rng.gauss(0, 0.05) for _ in range(count)]))
    data += b"\0" * (-len(data) % 32)
head = b"GGUF" + struct.pack("<IQQ", 3, len(shapes), len(meta)) + b"".join(meta) + infos
with open(sys.argv[1], "wb") as f:
    f.write(head + b"\0" * (-len(head) % 32) + data)

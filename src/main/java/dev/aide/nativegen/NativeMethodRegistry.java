package dev.aide.nativegen;

import dev.aide.Main;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class NativeMethodRegistry {
    private final Map<String, String> memberSymbols;
    private final List<NativeMethodRegistry.NativeMethodEntry> entries = Collections.synchronizedList(new ArrayList<>());

    public NativeMethodRegistry() {
        this.memberSymbols = new ConcurrentHashMap<>();
        this.noOpInitHook();
    }

    /**
     * Key used by the registry map: {@code owner + O_0.LL0o[4] + name + desc}.
     *
     * <p>Measured, not chosen. On the original native the key was sampled with one argument varied at a time:
     * {@code ("p","q","r") -> "pnullqr"}, {@code ("","q","r") -> "nullqr"}, {@code ("p","","r") -> "pnullr"},
     * {@code ("p","q","") -> "pnullq"} — i.e. owner, then a separator slot that was null in that environment,
     * then name and desc. The separator was identified in round 19z: {@code aide.ILi.O1o.OILI} builds the same
     * shape and, with {@code O.LL0o} filled by labelled strings, produced {@code owner + LL0o[4] + name + desc}
     * for every triple and for both a 64- and a 16-element filler. So the null in the earlier sample was
     * {@code LL0o[4]} itself.
     *
     * <p>The key never escapes this class (the only getter, {@code iIOi0()}, has no caller in the rebuilt tree),
     * but it is reproduced exactly, including the array read the original performs.
     */
    private static String memberKey(String text, String textAlt, String textNext) {
        return text + Main.runtimeMemberNames[4] + textAlt + textNext;
    }

    static String formatOutputText(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "abcabcabc" + text;
    }

    static String formatOutputTextSecondary(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "abcabcabc" + text;
    }

    static String formatOutputTextAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "abcabcabc" + text;
    }

    static String formatOutputTextHelper(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "abcabcabc" + text;
    }

    /* Recovered signature: body restored from original bytecode with constants inlined. */
    static java.util.function.Predicate createEntryFilterPredicate(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        // lambda$removeEntry$0: an entry matches when all three keys are equal.
        return (java.lang.Object candidateObj) -> {
            NativeMethodRegistry.NativeMethodEntry candidate = (NativeMethodRegistry.NativeMethodEntry) candidateObj;
            return candidate.ownerInternalName.equals(text)
                    && candidate.methodName.equals(textAlt)
                    && candidate.methodDescriptor.equals(text2);
        };
    }

    /**
     * Removes the registration of one member (original name {@code IIoOiL}).
     *
     * <p>Measured: with two registrations present, calling it for the first one left the map at one entry and the
     * list at one record, i.e. both the map entry and the record go away; calling it again, or for a key that was
     * never registered, changed nothing.
     */
    public void computeUnregisterMember(String text, String textAlt, String textNext) {
        this.memberSymbols.remove(memberKey(text, textAlt, textNext));
        synchronized (this.entries) {
            for (java.util.Iterator<NativeMethodRegistry.NativeMethodEntry> it = this.entries.iterator(); it.hasNext(); ) {
                NativeMethodRegistry.NativeMethodEntry nativeMethodEntry = it.next();
                if (nativeMethodEntry.ownerInternalName.equals(text) && nativeMethodEntry.methodName.equals(textAlt) && nativeMethodEntry.methodDescriptor.equals(textNext)) {
                    it.remove();
                    break;
                }
            }
        }
    }

    /**
     * Looks up the registered value for one member (original name {@code ii1Li}).
     *
     * <p>Measured: returns the same string that was passed as the fourth argument to {@code i0Io0} for that
     * member, and {@code null} after {@code IIoOiL} removed it or for a member that was never registered.
     */
    public String lookupNativeSymbol(String text, String textAlt, String textNext) {
        return this.memberSymbols.get(memberKey(text, textAlt, textNext));
    }

    public Map<String, String> getMemberSymbols() {
        return this.memberSymbols;
    }

    /**
     * Registers one member (original name {@code i0Io0}).
     *
     * <p>Measured against the original native:
     * <ul>
     *   <li>the record {@code oioI(owner, name, desc, value, flag)} is appended to {@code Li01} — the sampled
     *       record carried exactly the four strings and the boolean in argument order;</li>
     *   <li>the map gets {@code key(owner, name, desc) -> value} (the fourth argument), not the boolean;</li>
     *   <li>a second call with the same three key arguments but a different value and flag is a <em>no-op</em>:
     *       the map kept the first value and the list kept the first record (so this is not a replace);</li>
     *   <li>after {@code IIoOiL} removed the member, registering it again works.</li>
     * </ul>
     */
    public void registerMember(String text, String textAlt, String textNext, String textCur, boolean flag) {
        String textPrev = memberKey(text, textAlt, textNext);
        if (this.memberSymbols.containsKey(textPrev)) {
            return;
        }
        this.entries.add(new NativeMethodRegistry.NativeMethodEntry(text, textAlt, textNext, textCur, flag));
        this.memberSymbols.put(textPrev, textCur);
    }

    /**
     * Reports whether one member is registered (original name {@code ii0O0}).
     *
     * <p>Measured: {@code true} for a member registered by {@code i0Io0}, {@code false} after {@code IIoOiL}
     * removed it and for members that were never registered.
     */
    public boolean isRegistered(String text, String textAlt, String textNext) {
        return this.memberSymbols.containsKey(memberKey(text, textAlt, textNext));
    }

    /**
     * Snapshot of the registered group entries (original name {@code oo00i}).
     *
     * <p>Restored from a measurement, not from a guess: with the real library loaded and one entry pushed into
     * the private {@code Li01} list, the original {@code aide.ILi.i1O.oo00i()} returned a list of size 1 that
     * (a) was a different object on every call, (b) was equal to {@code Li01}, (c) accepted writes (a plain
     * {@code ArrayList}, not a view). So the body is a copy of the current entries:
     * {@code return new ArrayList<>(this.Li01);}
     *
     * <p>The previous body here returned a brand new empty list, which would have hidden every stored entry
     * from the two call sites that use it ({@code LL0} passes it to the writer together with the grouped map,
     * and {@code oL} takes its {@code size()}).
     */
    public List<NativeMethodRegistry.NativeMethodEntry> copyGroupEntries() {
        return new ArrayList<>(this.entries);
    }

    public Map<String, List<NativeMethodRegistry.NativeMethodEntry>> computeGroupEntriesByOwner() {
        ConcurrentHashMap<String, List<NativeMethodRegistry.NativeMethodEntry>> map = new ConcurrentHashMap<>();
        synchronized (this.entries) {
            for (NativeMethodRegistry.NativeMethodEntry nativeMethodEntry : this.entries) {
                map.computeIfAbsent(nativeMethodEntry.ownerInternalName, text -> new ArrayList<>()).add(nativeMethodEntry);
            }

            return map;
        }
    }

    /**
     * 原版 {@code aide.ILi.i1O.m7yrnud()V}：对任何 Java 可见状态都没有副作用，落为空体。
     *
     * <p>证据（{@code work/behaviour/M7yrnudInitOrder.java}，对原生类直接调用）：
     * 把「{@code aide.ILi.O} 初始化」与「{@code m7yrnud} 调用」拆成三段快照 ——
     * A = {@code O.<clinit>} 之后、B = {@code i1O.<clinit>} 之后、C = 调用之后，
     * 逐一比较 9 个 {@code aide.ILi.Oii} 缓存数组（{@code intCache}/{@code longCache}/{@code strCache}
     * 及各自的 {@code Present}/{@code Tag}）的**全部元素**：
     * {@code A==B} 且 {@code B==C}，两段都 {@code IDENTICAL}。另有
     * {@code M7yrnudDecide}（预热后 5 次调用 + 全新接收者）与 {@code M7yrnudCold}（冷启动）
     * 各自报相同摘要；{@code M7yrnudNull} 在干净 JVM 里三次调用后缓存仍全为 {@code null}。</p>
     *
     * <p>踩过的坑：早期探针 {@code M7yrnudField} 报「8 个缓存字段变了」，是**探针自身**的初始化顺序造成的
     * ——它首次快照时 {@code aide.ILi.O} 尚未 {@code <clinit>}，缓存为 {@code null}，第二次快照才触发
     * 初始化，于是被误记成方法写入。上表的三段拆解正是为了排除这个假象。</p>
     */
    private void noOpInitHook() {
        // observed to have no effect on any Java-visible state (see javadoc)
    }

    public static class NativeMethodEntry {
        public final boolean protectedFlag;
        public final String nativeSymbolName;
        public final String ownerInternalName;
        public final String methodDescriptor;
        public final String methodName;

        public NativeMethodEntry(String text, String textAlt, String text2, String text3, boolean flag) {
            this.ownerInternalName = text;
            this.methodName = textAlt;
            this.methodDescriptor = text2;
            this.nativeSymbolName = text3;
            this.protectedFlag = flag;
        }
    }
}

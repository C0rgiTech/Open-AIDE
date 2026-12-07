package dev.aide.util;

import dev.aide.Main;
import dev.aide.model.ClassMetadataEntry;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class AntWildcardMatcher {
    private static final int MAX_CACHE_SIZE = 50000;
    private final List<AntWildcardMatcher.CompiledFilterRule> filterMatcher;
    private final Map<String, Boolean> mappings = new ConcurrentHashMap<>();

    private AntWildcardMatcher(List<AntWildcardMatcher.CompiledFilterRule> items) {
        this.filterMatcher = items;
    }

    public static AntWildcardMatcher normaliseNameList(List<String> itemsAlt) {
        ArrayList items = new ArrayList();
        if (itemsAlt != null) {
            for (String text : itemsAlt) {
                if (text != null && !text.trim().isEmpty()) {
                    String textAlt = text.trim();
                    if (textAlt.startsWith("+")) {
                        items.add(new AntWildcardMatcher.CompiledFilterRule(AntWildcardMatcher.FilterAction.INCLUDE, textAlt.substring(1).trim()));
                    } else if (textAlt.startsWith("-")) {
                        items.add(new AntWildcardMatcher.CompiledFilterRule(AntWildcardMatcher.FilterAction.EXCLUDE, textAlt.substring(1).trim()));
                    } else {
                        items.add(new AntWildcardMatcher.CompiledFilterRule(AntWildcardMatcher.FilterAction.INCLUDE, textAlt));
                    }
                }
            }
        }

        return new AntWildcardMatcher(items);
    }

    @SafeVarargs
    public static AntWildcardMatcher flattenNameLists(List<String>... itemsAlt) {
        ArrayList items = new ArrayList();

        for (List list : itemsAlt) {
            if (list != null) {
                items.addAll(list);
            }
        }

        return normaliseNameList(items);
    }

    private static AntWildcardMatcher.ParsedPattern resolveParsedPattern(String text) {
        AntWildcardMatcher.ParsedPattern parsedPattern = new AntWildcardMatcher.ParsedPattern();
        String textAlt = text.trim();
        if (textAlt.startsWith("@")) {
            int count = textAlt.indexOf(32);
            if (count > 0) {
                parsedPattern.nameOrTagSecondary = textAlt.substring(1, count);
                textAlt = textAlt.substring(count + 1).trim();
            }
        }

        int countAlt = textAlt.indexOf(40);
        if (countAlt > 0) {
            parsedPattern.flag = true;
            int intSlot = textAlt.indexOf(41, countAlt);
            if (intSlot > 0) {
                String textNext = textAlt.substring(countAlt + 1, intSlot);
                parsedPattern.nameOrTagAuxiliary = "(" + textNext + ")";
                textAlt = textAlt.substring(0, countAlt).trim();
            }

            String[] strings = textAlt.split("\\s+");
            if (strings.length >= 3) {
                parsedPattern.nameOrTagTertiary = strings[strings.length - 1];
                parsedPattern.nameOrTagQuaternary = strings[strings.length - 2];
                StringBuilder out = new StringBuilder();

                for (int idx = 0; idx < strings.length - 2; idx++) {
                    if (idx > 0) {
                        out.append(" ");
                    }

                    out.append(strings[idx]);
                }

                parsedPattern.nameOrTag = out.toString();
            } else if (strings.length == 2) {
                parsedPattern.nameOrTag = strings[0];
                parsedPattern.nameOrTagTertiary = strings[1];
                parsedPattern.nameOrTagQuaternary = "*";
            } else {
                parsedPattern.nameOrTag = textAlt;
                parsedPattern.nameOrTagTertiary = "*";
                parsedPattern.nameOrTagQuaternary = "*";
            }
        } else {
            parsedPattern.nameOrTag = textAlt;
        }

        return parsedPattern;
    }

    public static AntWildcardMatcher resolveAntWildcardMatcher(List<String> itemsAlt, List<String> items2, boolean flag) {
        ArrayList items = new ArrayList();
        ArrayList list = new ArrayList();
        ArrayList listAlt = new ArrayList();
        if (itemsAlt != null) {
            for (String text : itemsAlt) {
                if (text != null && text.trim().startsWith("-")) {
                    list.add(text);
                } else {
                    listAlt.add(text);
                }
            }
        }

        if (flag) {
            items.addAll(listAlt);
            if (items2 != null) {
                items.addAll(items2);
            }

            items.addAll(list);
        } else {
            if (items2 != null) {
                items.addAll(items2);
            }

            items.addAll(listAlt);
            items.addAll(list);
        }

        return normaliseNameList(items);
    }

    public boolean matchesFieldByName(ClassMetadataEntry context, FieldNode fieldNode) {
        String entryName = this.formatOutputText(context.getName());
        String text = fieldNode.name;
        String descriptor = fieldNode.desc;
        Boolean booleanValue = null;

        for (AntWildcardMatcher.CompiledFilterRule compiledFilterRule : this.filterMatcher) {
            if (this.isOptionEnabled(compiledFilterRule, entryName, text, descriptor)) {
                booleanValue = compiledFilterRule.filterMatcher == AntWildcardMatcher.FilterAction.INCLUDE;
            }
        }

        if (booleanValue != null) {
            return booleanValue;
        }

        boolean booleanFlag = false;

        for (AntWildcardMatcher.CompiledFilterRule compiledFilterRuleAlt : this.filterMatcher) {
            if (!compiledFilterRuleAlt.flag && compiledFilterRuleAlt.filterMatcher == AntWildcardMatcher.FilterAction.INCLUDE) {
                booleanFlag = true;
                break;
            }
        }

        return !booleanFlag;
    }

    public boolean escapeThenMatch(String text) {
        String textAlt = this.formatOutputText(text);

        for (AntWildcardMatcher.CompiledFilterRule compiledFilterRule : this.filterMatcher) {
            if (!compiledFilterRule.flag && this.matchesCandidateByName(compiledFilterRule, textAlt)) {
                return true;
            }
        }

        return false;
    }

    public List<String> collectDistinct() {
        ArrayList items = new ArrayList();

        for (AntWildcardMatcher.CompiledFilterRule compiledFilterRule : this.filterMatcher) {
            items.add(compiledFilterRule.toString());
        }

        return items;
    }

    private boolean computeMatchesTargetPattern(AntWildcardMatcher.CompiledFilterRule compiledFilterRule, String text, String textAlt, String textNext) {
        if (!this.checkThresholdOrCondition(text, compiledFilterRule.nameOrTagTertiary)) {
            return false;
        }

        if (!compiledFilterRule.flag) {
            return true;
        }

        if (!this.matchesWildcardPattern(textAlt, compiledFilterRule.nameOrTag)) {
            return false;
        }

        if (compiledFilterRule.nameOrTagBackup != null && !"*".equals(compiledFilterRule.nameOrTagBackup)) {
            String textCur = this.locateEntryAlt(textNext);
            String textPrev = this.classifyByText(compiledFilterRule.nameOrTagBackup);
            if (textPrev == null) {
                if (!this.matchesWildcardPattern(textCur, compiledFilterRule.nameOrTagBackup)) {
                    return false;
                }
            } else if (!textCur.equals(textPrev)) {
                return false;
            }
        }

        if (compiledFilterRule.nameOrTagQuaternary != null) {
            String textExtra = this.locateEntry(textNext);
            String len = compiledFilterRule.nameOrTagQuaternary.substring(1, compiledFilterRule.nameOrTagQuaternary.length() - 1);
            return len.isEmpty() ? textExtra.isEmpty() : "*".equals(len) || this.computeMatchesTargetPattern(textExtra, len);
        } else {
            return true;
        }
    }

    public boolean isEligibleMethodOrInsn(ClassMetadataEntry context, MethodNode methodNode) {
        return this.matchesMethodByName(context.getName(), methodNode);
    }

    public boolean checkThresholdOrConditionAlt(String text) {
        if (text == null) {
            return false;
        }

        String textAlt = this.formatOutputText(text);
        Boolean booleanValue = this.mappings.get(textAlt);
        if (booleanValue != null) {
            return booleanValue;
        }

        boolean flag = this.checkThresholdOrCondition(textAlt);
        if (this.mappings.size() < 50000) {
            this.mappings.put(textAlt, flag);
        }

        return flag;
    }

    private String classifyByText(String text) {
        if (text != null && !text.isEmpty()) {
            int intCount = 0;

            String textAlt;
            for (textAlt = text; textAlt.endsWith("[]"); textAlt = textAlt.substring(0, textAlt.length() - 2)) {
                intCount++;
            }
            return "[".repeat(intCount) + switch (textAlt) {
                case "void" -> "V";
                case "boolean" -> "Z";
                case "byte" -> "B";
                case "char" -> "C";
                case "short" -> "S";
                case "int" -> "I";
                case "long" -> "J";
                case "float" -> "F";
                case "double" -> "D";
                default -> {
                    if (textAlt.startsWith("L") && textAlt.endsWith(";")) {
                        yield textAlt;
                    } else if (textAlt.startsWith("[")) {
                        yield textAlt;
                    } else {
                        yield "L" + textAlt.replace('.', '/') + ";";
                    }
                }
            };
        } else {
            return null;
        }
    }

    public boolean isOptionEnabled(ClassMetadataEntry context) {
        return this.checkThresholdOrConditionAlt(context.getName());
    }

    private boolean matchesCandidateByName(AntWildcardMatcher.CompiledFilterRule compiledFilterRule, String text) {
        return this.checkThresholdOrCondition(text, compiledFilterRule.nameOrTagTertiary);
    }

    private boolean matchesWildcardPattern(String text, String textAlt) {
        if (textAlt == null || "*".equals(textAlt)) {
            return true;
        }

        if (text == null) {
            return false;
        }

        if (textAlt.endsWith("*") && textAlt.length() > 1) {
            String len = textAlt.substring(0, textAlt.length() - 1);
            if (!len.contains("*")) {
                return text.startsWith(len);
            }
        }

        if (textAlt.startsWith("*") && textAlt.length() > 1) {
            String textNext = textAlt.substring(1);
            if (!textNext.contains("*")) {
                return text.endsWith(textNext);
            }
        }

        return text.equals(textAlt);
    }

    private String formatOutputText(String text) {
        return text.replace('.', '/');
    }

    private String locateEntry(String text) {
        int intSlot = text.indexOf(41);
        return intSlot > 0 ? text.substring(1, intSlot) : "";
    }

    public String renderCTypeHelper(String text) {
        String textAlt = this.formatOutputText(text);
        AntWildcardMatcher.CompiledFilterRule compiledFilterRule = null;

        for (AntWildcardMatcher.CompiledFilterRule compiledFilterRuleAlt : this.filterMatcher) {
            if (!compiledFilterRuleAlt.flag && this.matchesCandidateByName(compiledFilterRuleAlt, textAlt)) {
                compiledFilterRule = compiledFilterRuleAlt;
            }
        }

        return compiledFilterRule != null ? compiledFilterRule.toString() : null;
    }

    private String locateEntryAlt(String text) {
        int intSlot = text.indexOf(41);
        return intSlot >= 0 && intSlot + 1 < text.length() ? text.substring(intSlot + 1) : "";
    }

    private boolean checkThresholdOrCondition(String text) {
        Boolean booleanValue = null;
        Object obj = null;

        for (AntWildcardMatcher.CompiledFilterRule compiledFilterRule : this.filterMatcher) {
            if (!compiledFilterRule.flag && this.matchesCandidateByName(compiledFilterRule, text)) {
                booleanValue = compiledFilterRule.filterMatcher == AntWildcardMatcher.FilterAction.INCLUDE;
            }
        }

        if (booleanValue == null) {
            boolean booleanFlag = false;

            for (AntWildcardMatcher.CompiledFilterRule compiledFilterRuleAlt : this.filterMatcher) {
                if (!compiledFilterRuleAlt.flag && compiledFilterRuleAlt.filterMatcher == AntWildcardMatcher.FilterAction.INCLUDE) {
                    booleanFlag = true;
                    break;
                }
            }

            booleanValue = !booleanFlag;
        }

        return booleanValue;
    }

    public boolean matchesMethodByName(String text, MethodNode methodNode) {
        String textAlt = this.formatOutputText(text);
        String textNext = methodNode.name;
        String descriptor = methodNode.desc;
        Boolean booleanValue = null;

        for (AntWildcardMatcher.CompiledFilterRule compiledFilterRule : this.filterMatcher) {
            if (this.computeMatchesTargetPattern(compiledFilterRule, textAlt, textNext, descriptor)) {
                booleanValue = compiledFilterRule.filterMatcher == AntWildcardMatcher.FilterAction.INCLUDE;
            }
        }

        if (booleanValue != null) {
            return booleanValue;
        }

        boolean booleanFlag = false;

        for (AntWildcardMatcher.CompiledFilterRule compiledFilterRuleAlt : this.filterMatcher) {
            if (compiledFilterRuleAlt.filterMatcher == AntWildcardMatcher.FilterAction.INCLUDE && this.checkThresholdOrCondition(textAlt, compiledFilterRuleAlt.nameOrTagTertiary)) {
                booleanFlag = true;
                break;
            }
        }

        return !booleanFlag;
    }

    private boolean checkThresholdOrCondition(String text, String textAlt) {
        if (textAlt != null && !textAlt.isEmpty()) {
            text = text.replace('.', '/');
            textAlt = textAlt.replace('.', '/');
            return this.scanCharactersWithBudget(text, textAlt);
        } else {
            return false;
        }
    }

    public boolean isOptionEnabled(String text) {
        return this.checkThresholdOrConditionAlt(text);
    }

    private boolean computeMatchesTargetPattern(String text, String textAlt) {
        if (!textAlt.isEmpty() && !"*".equals(textAlt)) {
            if (!textAlt.contains(" ") && !textAlt.contains(Main.runtimeMemberNames[4])) {
                return text.equals(textAlt);
            }

            String[] strings = textAlt.split(",");
            String[] stringsAlt = text.isEmpty() ? new String[0] : text.split("(?<=\\]);");
            if (strings.length != stringsAlt.length) {
                return false;
            }

            for (int idx = 0; idx < strings.length; idx++) {
                String textNext = strings[idx].trim();
                String textCur = stringsAlt[idx].trim();
                String textPrev = this.classifyByText(textNext);
                if (textPrev == null) {
                    if (!textCur.equals(textNext)) {
                        return false;
                    }
                } else if (!textCur.equals(textPrev)) {
                    return false;
                }
            }

            return true;
        } else {
            return true;
        }
    }

    private boolean isOptionEnabled(AntWildcardMatcher.CompiledFilterRule compiledFilterRule, String text, String textAlt, String textNext) {
        return !this.checkThresholdOrCondition(text, compiledFilterRule.nameOrTagTertiary) ? false : !compiledFilterRule.flag;
    }

    public int readCachedCounter() {
        return this.filterMatcher.size();
    }

    @Override
    public String toString() {
        return "FilterUtils{rules=" + this.filterMatcher.size() + ", cacheSize=" + this.mappings.size() + "}";
    }

    private boolean scanCharactersWithBudget(String text, String textAlt) {
        int len = text.length();
        int lenAlt = textAlt.length();
        if (lenAlt == 0) {
            return len == 0;
        }

        boolean[] flags = new boolean[lenAlt + 1];
        flags[0] = true;

        for (int idx = 1; idx <= lenAlt; idx++) {
            if (textAlt.charAt(idx - 1) == '*' && idx > 1 && textAlt.charAt(idx - 2) == '*') {
                flags[idx] = flags[idx - 2];
            }
        }

        for (int idxAlt = 1; idxAlt <= len; idxAlt++) {
            boolean flag = flags[0];
            flags[0] = false;

            for (int idxNext = 1; idxNext <= lenAlt; idxNext++) {
                boolean flagAlt = flags[idxNext];
                char ch = textAlt.charAt(idxNext - 1);
                if (ch == '*') {
                    if (idxNext > 1 && textAlt.charAt(idxNext - 2) == '*') {
                        flags[idxNext] = flags[idxNext - 2] || flags[idxNext];
                    } else {
                        flags[idxNext] = flag && text.charAt(idxAlt - 1) != '/';
                    }
                } else if (ch == '?') {
                    flags[idxNext] = flag;
                } else if (ch == '/') {
                    flags[idxNext] = flag && text.charAt(idxAlt - 1) == '/';
                } else {
                    flags[idxNext] = flag && ch == text.charAt(idxAlt - 1);
                }

                flag = flagAlt;
            }
        }

        return flags[lenAlt];
    }

    private enum FilterAction {
        EXCLUDE,
        INCLUDE;

        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
    }

    private static class ParsedPattern {
        String nameOrTagQuaternary;
        String nameOrTagSecondary = null;
        String nameOrTagAuxiliary;
        String nameOrTagTertiary;
        String nameOrTag;
        boolean flag;

        private ParsedPattern() {
            this.nameOrTagQuaternary = null;
            this.nameOrTagTertiary = null;
            this.nameOrTagAuxiliary = null;
            this.flag = false;
        }
    }

    private static class CompiledFilterRule {
        final String nameOrTagBackup;
        final String nameOrTagSecondary;
        final String nameOrTagAuxiliary;
        final AntWildcardMatcher.FilterAction filterMatcher;
        final int indexOrCount;
        final String nameOrTag;
        final String nameOrTagQuaternary;
        final boolean flag;
        final String nameOrTagTertiary;

        CompiledFilterRule(AntWildcardMatcher.FilterAction filterAction, String text) {
            this.filterMatcher = filterAction;
            this.nameOrTagAuxiliary = text;
            AntWildcardMatcher.ParsedPattern parsedPattern = AntWildcardMatcher.resolveParsedPattern(text);
            this.nameOrTagSecondary = parsedPattern.nameOrTagSecondary;
            this.nameOrTagTertiary = parsedPattern.nameOrTag;
            this.nameOrTagBackup = parsedPattern.nameOrTagQuaternary;
            this.nameOrTag = parsedPattern.nameOrTagTertiary;
            this.nameOrTagQuaternary = parsedPattern.nameOrTagAuxiliary;
            this.flag = parsedPattern.flag;
            this.indexOrCount = computeMixedHashInt(this.nameOrTagTertiary);
        }

        private static int computeMixedHashInt(String text) {
            if (text != null && !text.isEmpty()) {
                String textAlt = text.replace('.', '/');
                if (!textAlt.contains("*") && !textAlt.contains("?")) {
                    return 1000 + textAlt.length();
                }

                int intCount = 0;
                String[] strings = textAlt.split("/");

                for (String textNext : strings) {
                    if (textNext.equals("**")) {
                        intCount++;
                    } else if (!textNext.contains("*") && !textNext.contains("?")) {
                        intCount += 100;
                    } else {
                        intCount += 10;
                    }
                }

                return intCount;
            } else {
                return 0;
            }
        }
    }
}

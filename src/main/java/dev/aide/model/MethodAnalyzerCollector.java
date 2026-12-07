package dev.aide.model;

import org.objectweb.asm.tree.ClassNode;

import java.util.ArrayList;
import java.util.List;

public class MethodAnalyzerCollector {
    public static List<MethodAccessFlags> collectFieldAnalyzers(ClassMetadataEntry context) {
        ClassNode classNode = context.getClassNode();
        ArrayList items = new ArrayList();
        classNode.methods.forEach(methodNode -> items.add(MethodAccessFlags.createMethodAnalyzer(methodNode, context)));
        return items;
    }

}

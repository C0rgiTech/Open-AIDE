package dev.aide.model;

import org.objectweb.asm.tree.ClassNode;

import java.util.ArrayList;
import java.util.List;

public class FieldAnalyzerCollector {
    public static List<FieldAccessFlags> collectFieldAnalyzers(ClassMetadataEntry context) {
        ClassNode classNode = context.getClassNode();
        ArrayList items = new ArrayList();
        classNode.fields.forEach(fieldNode -> items.add(FieldAccessFlags.createMethodAnalyzer(fieldNode, context)));
        return items;
    }

}

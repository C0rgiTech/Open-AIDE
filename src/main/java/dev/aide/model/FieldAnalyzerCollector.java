package dev.aide.model;

import java.util.ArrayList;
import java.util.List;
import org.objectweb.asm.tree.ClassNode;

public class FieldAnalyzerCollector {
   public static List<FieldAccessFlags> collectFieldAnalyzers(ClassMetadataEntry context) {
      ClassNode classNode = context.getClassNode();
      ArrayList items = new ArrayList();
      classNode.fields.forEach(fieldNode -> items.add(FieldAccessFlags.createMethodAnalyzer(fieldNode, context)));
      return items;
   }

   }

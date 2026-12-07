package dev.aide.nativegen;

import java.util.IdentityHashMap;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

public final class StringConcatAnalyzer {
   private StringConcatAnalyzer() {
   }

   public static boolean computeMatchesTargetPattern(InvokeDynamicInsnNode invokeDynamicInsnNode) {
      if (invokeDynamicInsnNode == null) {
         return false;
      } else {
         Type type = Type.getReturnType(invokeDynamicInsnNode.desc);
         if (type.getSort() == 10 && "java/lang/String".equals(type.getInternalName())) {
            Handle handle = invokeDynamicInsnNode.bsm;
            return handle != null && "java/lang/invoke/StringConcatFactory".equals(handle.getOwner())
               ? "makeConcatWithConstants".equals(handle.getName()) || "makeConcat".equals(handle.getName())
               : false;
         } else {
            return false;
         }
      }
   }

   public static boolean isStringConcatCandidate(MethodNode methodNode) {
      if (!scanLabelNodes(methodNode)) {
         return false;
      }

      boolean booleanFlag = false;
      boolean flag = false;
      boolean flagAlt = false;

      for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
         int intOpcode = idx.getOpcode();
         if (intOpcode == 58) {
            flagAlt = true;
         } else if (idx instanceof MethodInsnNode methodInsn) {
            if (intOpcode == 182 && "java/lang/String".equals(methodInsn.owner) && "length".equals(methodInsn.name) && "()I".equals(methodInsn.desc)) {
               booleanFlag = true;
            }
         } else if (idx instanceof InvokeDynamicInsnNode invokeDynamicInsnNode && computeMatchesTargetPattern(invokeDynamicInsnNode)) {
            flag = true;
         }
      }

      return booleanFlag && flag && flagAlt;
   }

   public static boolean scanLabelNodes(MethodNode methodNode) {
      if (methodNode != null && methodNode.instructions != null && methodNode.instructions.size() != 0) {
         IdentityHashMap identityHashMap = new IdentityHashMap();
         int intCount = 0;

         for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; intCount++) {
            if (idx instanceof LabelNode label) {
               identityHashMap.put(label, intCount);
            }

            idx = idx.getNext();
         }

         intCount = 0;

         for (AbstractInsnNode idxAlt = methodNode.instructions.getFirst(); idxAlt != null; intCount++) {
            if (idxAlt instanceof JumpInsnNode jumpInsn) {
               Integer integer = (Integer)identityHashMap.get(jumpInsn.label);
               if (integer != null && integer <= intCount) {
                  return true;
               }
            } else if (idxAlt instanceof IincInsnNode) {
               return true;
            }

            idxAlt = idxAlt.getNext();
         }

         return false;
      } else {
         return false;
      }
   }
}

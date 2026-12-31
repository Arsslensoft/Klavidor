# libklavidor_mldsa: mldsa-native (see SOURCE) behind kmldsa.h.
#
# Gradle builds it for each Android ABI (android/app/build.gradle.kts). The tests
# run on the build machine, which needs a build of its own, from mobile/:
#
#   cmake -S native/mldsa -B build/mldsa-host -DKLAVIDOR_MLDSA_JNI=ON
#   cmake --build build/mldsa-host
#
# KLAVIDOR_MLDSA_JNI (on for Android) adds the Java bindings, which the Android
# unit tests load and which need a JDK. `flutter test` does not.
# iOS does not use this file: the Xcode targets compile the two .c files.
cmake_minimum_required(VERSION 3.22.1)
project(klavidor_mldsa C)

option(KLAVIDOR_MLDSA_JNI "Add the Java bindings" ${ANDROID})

add_library(klavidor_mldsa SHARED kmldsa.c mldsa_all.c)
set_target_properties(klavidor_mldsa PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON C_VISIBILITY_PRESET hidden)
target_include_directories(klavidor_mldsa PRIVATE upstream/mldsa)
target_compile_options(klavidor_mldsa PRIVATE -O3)

if(KLAVIDOR_MLDSA_JNI)
  target_sources(klavidor_mldsa PRIVATE kmldsa_jni.c)
  if(NOT ANDROID)
    find_package(JNI REQUIRED)
    target_include_directories(klavidor_mldsa PRIVATE ${JNI_INCLUDE_DIRS})
  endif()
endif()

if(ANDROID)
  # 16 KB pages, and no build ID, so the same sources give the same bytes
  target_link_options(klavidor_mldsa PRIVATE "-Wl,-z,max-page-size=16384" "-Wl,--build-id=none")
endif()

FROM ubuntu:22.04

ARG HASH_PATCH
ARG COMMIT
ARG PATCH_DUMP=-p
ARG arm
ARG arm64
ARG x64

ENV DEPOT_TOOLS_PATH=/depot_tools
ENV TEMP_ENGINE=/engine
ENV ENGINE_PATH=/customEngine
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/depot_tools
ENV WAIT=4
ENV arm64=${arm64:-arm64-v8a}
ENV arm=${arm:-armeabi-v7a}
ENV x64=${x64:-x86_64}
ENV HASH_PATCH=$HASH_PATCH
ENV COMMIT=$COMMIT
ENV PATCH_DUMP=$PATCH_DUMP

RUN apt-get update && \
  DEBIAN_FRONTEND="noninteractive" apt-get install -y git git-svn git-man wget curl software-properties-common unzip python3-pip python3 lsb-release sudo apt-transport-https tzdata python3-pkgconfig default-jre default-jdk ninja-build && \
  mkdir -p /t

ENTRYPOINT ["/bin/sh", "-ec", "cd /t && pip3 install wheel && pip3 install . && rm -rf ${DEPOT_TOOLS_PATH} ${TEMP_ENGINE} ${ENGINE_PATH} && git clone https://chromium.googlesource.com/chromium/tools/depot_tools.git ${DEPOT_TOOLS_PATH} && git clone https://github.com/flutter/flutter.git ${TEMP_ENGINE} && mkdir -p ${ENGINE_PATH} && cd ${TEMP_ENGINE} && git config --global user.email \"reflutter@example.com\" && git config --global user.name \"reflutter\" && git fetch origin ${COMMIT} && git reset --hard FETCH_HEAD && cp /t/enginehash*.csv . 2>/dev/null || true && reflutter -b ${HASH_PATCH} ${PATCH_DUMP} && echo 'reflutter' > REFLUTTER && git add . && git commit -am \"reflutter\" && cd ${ENGINE_PATH} && echo 'solutions = [{\"managed\": False,\"name\": \".\",\"url\": \"'${TEMP_ENGINE}'\",\"custom_deps\": {},\"deps_file\": \"DEPS\",\"safesync_url\": \"\",},]' > .gclient && gclient sync --no-history && cp /t/enginehash*.csv . 2>/dev/null || true && reflutter -b ${HASH_PATCH} ${PATCH_DUMP} && echo \"Wait... Change the source code...\" && sleep $WAIT && GN_GOMA="" && if engine/src/flutter/tools/gn --help 2>&1 | grep -q -- --no-goma; then GN_GOMA="--no-goma"; fi && if [ \"$arm64\" != \"0\" ]; then engine/src/flutter/tools/gn $GN_GOMA --android --android-cpu=arm64 --runtime-mode=release && ninja -C engine/src/out/android_release_arm64 lib.stripped/libflutter.so && cp engine/src/out/android_release_arm64/lib.stripped/libflutter.so /t/libflutter_arm64.so; fi && if [ \"$arm\" != \"0\" ]; then engine/src/flutter/tools/gn $GN_GOMA --android --android-cpu=arm --runtime-mode=release && ninja -C engine/src/out/android_release lib.stripped/libflutter.so && cp engine/src/out/android_release/lib.stripped/libflutter.so /t/libflutter_arm.so; fi && if [ \"$x64\" != \"0\" ]; then engine/src/flutter/tools/gn $GN_GOMA --android --android-cpu=x64 --runtime-mode=release && ninja -C engine/src/out/android_release_x64 lib.stripped/libflutter.so && cp engine/src/out/android_release_x64/lib.stripped/libflutter.so /t/libflutter_x64.so; fi"]

CMD ["bash"]

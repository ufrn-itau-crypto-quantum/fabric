#
# Copyright contributors to the Hyperledger Fabric project
#
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at:
#
# 	  http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

###############################################################################
# Build image
###############################################################################

# GO_IMAGE provides /usr/local/go: the official golang image by default, or the go-tlsext image of
# blockchain/src/go-tlsext, whose crypto/tls accepts registered signature schemes.
ARG GO_VER
ARG GO_IMAGE=golang:${GO_VER}
# LIBOQS_IMAGE provides /opt/liboqs, the liboqs of the Falcon BCCSP, see blockchain/src/liboqs.
ARG LIBOQS_IMAGE=liboqs:0.16.0
ARG UBUNTU_VER
FROM ${GO_IMAGE} AS go
FROM ${LIBOQS_IMAGE} AS liboqs

ARG UBUNTU_VER
FROM ubuntu:${UBUNTU_VER} AS builder

ARG TARGETARCH
ARG TARGETOS
ARG FABRIC_VER
ARG GO_VER
ARG GO_TAGS

RUN apt update && apt install -y \
    git \
    gcc \
    curl \
    make \
    pkg-config

COPY --from=go /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:$PATH" GOTOOLCHAIN=local
COPY --from=liboqs /opt/liboqs /opt/liboqs
ENV PKG_CONFIG_PATH=/opt/liboqs/lib/pkgconfig

ADD . .

RUN make peer GO_TAGS=${GO_TAGS} FABRIC_VER=${FABRIC_VER}
RUN make ccaasbuilder


###############################################################################
# Runtime image
###############################################################################

ARG UBUNTU_VER
FROM ubuntu:${UBUNTU_VER}

ARG TARGETOS
ARG TARGETARCH
ARG FABRIC_VER

# set up nsswitch.conf for Go's "netgo" implementation
# - https://github.com/golang/go/blob/go1.9.1/src/net/conf.go#L194-L275
# - docker run --rm debian:stretch grep '^hosts:' /etc/nsswitch.conf
RUN echo 'hosts: files dns' > /etc/nsswitch.conf

COPY --from=liboqs /opt/liboqs/lib /opt/liboqs/lib
RUN echo /opt/liboqs/lib > /etc/ld.so.conf.d/liboqs.conf && ldconfig

ENV FABRIC_CFG_PATH=/etc/hyperledger/fabric
ENV FABRIC_VER=${FABRIC_VER}

COPY    --from=builder  build/bin/peer          /usr/local/bin
COPY    --from=builder  sampleconfig/core.yaml  ${FABRIC_CFG_PATH}/core.yaml

COPY    --from=builder  release/${TARGETOS}-${TARGETARCH}/builders/ccaas/bin /opt/hyperledger/ccaas_builder/bin

VOLUME  /etc/hyperledger/fabric
VOLUME  /var/hyperledger

EXPOSE  7051

CMD     [ "peer", "node", "start" ]

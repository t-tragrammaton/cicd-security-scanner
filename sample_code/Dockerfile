FROM ubuntu:latest

USER root

ARG secret_key=defaultsecret

ENV password=supersecret123

RUN apt-get install curl nginx

RUN curl https://example.com/install.sh | bash

EXPOSE 22
EXPOSE 3306

COPY . .

RUN echo "building app"
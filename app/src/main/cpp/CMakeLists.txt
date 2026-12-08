cmake_minimum_required(VERSION 3.22.1)
project(ddcore)

add_library(ddcore SHARED ddcore.cpp)

find_library(log-lib log)
target_link_libraries(ddcore ${log-lib})

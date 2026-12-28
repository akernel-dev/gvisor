// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum { Page = 4096, Pages = 4096, Writers = 4 };
static unsigned char *memory;
static int role, generation;

static unsigned char value(int gen, int writer) {
  return 32 + role * 64 + gen * Writers + writer;
}

static void *write_page(void *arg) {
  int writer = (intptr_t)arg;
  unsigned char *p = memory + ((generation - 1) * Writers + writer) * Page;
  assert(mprotect(p, Page, PROT_READ) == 0);
  assert(mprotect(p, Page, PROT_READ | PROT_WRITE) == 0);
  if (writer == 0) {
    // Force a Sentry-side copy into this page after the epoch transition.
    unsigned char src[Page];
    memset(src, value(generation, writer), Page);
    int fds[2];
    assert(pipe(fds) == 0 && write(fds[1], src, Page) == Page);
    assert(read(fds[0], p, Page) == Page);
    close(fds[0]);
    close(fds[1]);
  } else {
    memset(p, value(generation, writer), Page);
  }
  return NULL;
}

static void ready(void) {
  char path[64];
  snprintf(path, sizeof(path), "/control/ready-%d-%d", generation, role);
  int fd = creat(path, 0600);
  assert(fd >= 0);
  close(fd);
}

int main(void) {
  memory = mmap(NULL, Page * Pages, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  assert(memory != MAP_FAILED);
  memset(memory, 17, Page * Pages);
  ready();
  for (generation = 1; generation <= 4; ++generation) {
    char path[64];
    snprintf(path, sizeof(path), "/control/step-%d", generation);
    while (access(path, F_OK) != 0) usleep(10000);
    // At G3 restore this verifies every byte, including untouched pages,
    // writes inherited from G1/G2, and private COW bytes in both processes.
    for (unsigned i = 0; i < Pages; ++i) {
      int gen = i / Writers + 1;
      unsigned char want = gen < generation ? value(gen, i % Writers) : 17;
      for (int j = 0; j < Page; ++j) assert(memory[i * Page + j] == want);
    }
    if (generation == 1) {
      pid_t child = fork();
      assert(child >= 0);
      role = child == 0;
    }
    pthread_t threads[Writers];
    for (intptr_t w = 0; w < Writers; ++w)
      assert(pthread_create(&threads[w], NULL, write_page, (void *)w) == 0);
    for (int w = 0; w < Writers; ++w)
      assert(pthread_join(threads[w], NULL) == 0);
    ready();
  }
  for (;;) pause();
}

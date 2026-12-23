// Harmless test program: text that exists only while it runs, and COM calls.
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>

static const volatile unsigned char hidden[] = { 0x31, 0x28, 0x2b, 0x12, 0x16, 0x52, 0x44, 0x41, 0x19, 0x1d, 0x13, 0x1e, 0x18, 0xee, 0xad, 0xe3, 0xf1, 0xed, 0xe2, 0xe2, 0xf9, 0xfd, 0xb4, 0xe6 };

// Each byte is XORed with its position plus a running key.
__declspec(noinline) static char *reveal(const volatile unsigned char *data, int n, unsigned char key) {
  char *out = malloc(n + 1);
  for (int i = 0; i < n; i++) out[i] = data[i] ^ (unsigned char)(key + i * 3);
  out[n] = 0;
  return out;
}

__declspec(noinline) static int show(void) {
  char *s = reveal(hidden, sizeof hidden, 0x59);
  int n = puts(s);
  free(s);
  return n;
}

__declspec(noinline) static HRESULT desktop(void) {
  IShellFolder *folder;
  HRESULT hr = SHGetDesktopFolder(&folder);
  if (FAILED(hr)) return hr;
  IEnumIDList *list;
  if (SUCCEEDED(IShellFolder_EnumObjects(folder, NULL, SHCONTF_FOLDERS | SHCONTF_NONFOLDERS, &list))) IEnumIDList_Release(list);
  IShellFolder_Release(folder);
  return S_OK;
}

__declspec(noinline) static HRESULT link(void) {
  IUnknown *p;
  HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&p);
  if (SUCCEEDED(hr)) IUnknown_Release(p);
  return hr;
}

int main(int argc, char **argv) {
  CoInitialize(NULL);
  return show() + desktop() + link();
}

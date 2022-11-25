#include "..\Main.hpp"

// this is just a relative size/guess size (not an exact size)
#define PE_INFORMATION_SIZE 0x1000

// Windows function types
using LoadLibraryA_t = HMODULE(__stdcall*)(LPCSTR);
using GetProcAddress_t = int64_t(__stdcall*)(HMODULE, LPCSTR);
using DllMain_t = int(__stdcall*)(HMODULE, DWORD, PVOID);

// create a structure that contains pointers to essential functions that are not to public use by injected code into the target process
struct Shellcode
{
	LoadLibraryA_t LoadLibraryFunction;
	GetProcAddress_t GetProcAddressFunction;
};

// main function that is injected into the target process to initalize a manual mapped DLL
void ExecuteShellcode(Shellcode* shellcode)
{
	PBYTE DLLBaseAddress = (PBYTE)shellcode;

	// define our main functions that will be used
	LoadLibraryA_t LoadLibraryA = shellcode->LoadLibraryFunction;
	GetProcAddress_t GetProcAddress = shellcode->GetProcAddressFunction;

	// PE information headers
	PIMAGE_DOS_HEADER DllDosHeader = (PIMAGE_DOS_HEADER)DLLBaseAddress;
	PIMAGE_NT_HEADERS DllNTHeaders = (PIMAGE_NT_HEADERS)(DLLBaseAddress + DllDosHeader->e_lfanew);
	IMAGE_OPTIONAL_HEADER DllOptionalHeader = DllNTHeaders->OptionalHeader;


}

namespace Injector
{
	void Inject(Process TargetProcess, const char* DLLFileName)
	{
		// get the full path to the dll
		char* DLLFilePath = new char[MAX_PATH];
		if (!GetFullPathNameA(DLLFileName, MAX_PATH, DLLFilePath, NPTR))
		{
			std::cout << "[Error]: Could not convert \"DLL File Name\" to \"DLL File Directory\"" << std::endl;
			return;
		}

		// create a file data structure to store the size of the DLL in bytes (what we need mainly) and call FileFirstFileA to retrieve that info
		WIN32_FIND_DATAA DLLFileInfo = {};
		if (Invalid(FindFirstFileA(DLLFilePath, &DLLFileInfo)))
		{
			std::cout << "[Error]: DLL File does not exist/directory is misspelled" << std::endl;
			return;
		}

		// attempt to open the file for read access and check if it worked
		HANDLE DLL = (HANDLE)OpenFile(DLLFileName, new OFSTRUCT, OF_READ);
		if (Invalid(DLL))
		{
			std::cout << "[Error]: File Access is restricted" << std::endl;
			return;
		}

		// create a size variable with the total size of the file then create a byte array to store the DLL bytes in
		uint64_t FileSize = DLLFileInfo.nFileSizeLow + DLLFileInfo.nFileSizeHigh;
		BYTE* DLLBytes = allocatewt(PBYTE, FileSize); // DLL Bytes is the bytes/source code compiled into bytes from the target DLL (aka it contains all of the DLL)
		if (!ReadFile(DLL, DLLBytes, FileSize, NPTR, NPTR))
		{
			std::cout << "[Error]: Possible system interupt or tampering" << std::endl;
			return;
		}

		// dlls PE information stored at the beginning of the file & store the process handle into ProcessHandle
		PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)DLLBytes;
		PIMAGE_NT_HEADERS NTHeaders = (PIMAGE_NT_HEADERS)(DLLBytes + DosHeader->e_lfanew);
		PIMAGE_SECTION_HEADER Section = IMAGE_FIRST_SECTION(NTHeaders);
		HANDLE ProcessHandle = TargetProcess.GetProcessHandle();

		// try to allocate a base address for the DLL
		PVOID DLLBaseAddress = VirtualAllocEx(ProcessHandle, NPTR, NTHeaders->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
		if (!DLLBaseAddress)
		{
			std::cout << "[Error]: Access denied to target process (1)" << std::endl;
			return;
		}

		// loop through all of the sections and allocate them on the newly created base address for the DLL
		for (uint8_t i = 0; i < NTHeaders->FileHeader.NumberOfSections; i++)
		{
			if (!WriteProcessMemory(ProcessHandle, (BYTE*)DLLBaseAddress + Section->VirtualAddress, DLLBytes + Section->PointerToRawData, Section->SizeOfRawData, NPTR))
			{
				std::cout << "[Error]: Access denied to target process (2)" << std::endl;
				return;
			}
			// (just incase you forget) this actually adds the size of the class to itself, for example: Section is 16 bytes, Section++ = adds 16 bytes to that class pointer
			Section++;
		}

		// create a shellcode structure to write to the target processes memory for the injected shellcode function to use
		Shellcode shellcode = {};
		shellcode.LoadLibraryFunction = (LoadLibraryA_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
		shellcode.GetProcAddressFunction = (GetProcAddress_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcAddress");

		// copy the Shellcode structure's bytes into the DLL's bytes (does not cause corruption because the first 16 bytes arent used (Shellcode is 16 bytes)) & write the PE Information of the DLL to the process
		memcpy(DLLBytes, &shellcode, sizeof(Shellcode));
		if (!WriteProcessMemory(ProcessHandle, DLLBaseAddress, DLLBytes, PE_INFORMATION_SIZE, NPTR))
		{
			std::cout << "[Error]: Access denied to target process (3)" << std::endl;
			return;
		}

		// allocate memory to the target process to write the shellcode function to
		PVOID ShellcodeAddress = VirtualAllocEx(ProcessHandle, NPTR, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
		if (!ShellcodeAddress)
		{
			std::cout << "[Error]: Access denied to target process (4)" << std::endl;
			return;
		}

		// write the shellcode function to the target process
		if (!WriteProcessMemory(ProcessHandle, ShellcodeAddress, ExecuteShellcode, 0x1000, NPTR))
		{
			std::cout << "[Error]: Access denied to target process (5)" << std::endl;
			return;
		}

		// create a thread inside the target process that executes the shellcode and check if the thread succeeded
		HANDLE ShellcodeThread = CreateRemoteThread(ProcessHandle, NULL, 0, (PTHREAD_START_ROUTINE)ShellcodeAddress, DLLBaseAddress, 0, NPTR);
		if (Invalid(ShellcodeThread))
		{
			std::cout << "[Error]: Thread creation failed" << std::endl;
			CloseHandle(ShellcodeThread);
			return;
		}
	}
}
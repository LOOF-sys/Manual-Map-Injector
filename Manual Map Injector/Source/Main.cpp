#include "Main.hpp"
#include "Injector/Injector.hpp"

int main()
{
	std::string ProcessName = "";
	std::string DLLPath = "";

	std::cout << "Process to Inject: ";
	std::cin >> ProcessName;

	std::cout << "DLL to load: ";
	std::cin >> DLLPath;

	Process TargetProcess = ProcessName.c_str();
	if (!TargetProcess.IsInitalized())
	{
		std::cout << "Invalid Process Name/Process not opened" << std::endl;
		return 0;
	}

	Injector::Inject(TargetProcess, DLLPath.c_str());

	system("pause");
}	

#pragma region

char* ConvertPathToFileName(char* array, uint64_t size)
{
	uint64_t BackslashPosition = 0;

	for (uint64_t i = 0; i < size; i++)
	{
		if (array[i] == '\\')
		{
			BackslashPosition = i;
		}
	}

	uint64_t newlength = size - BackslashPosition;
	char* filename = new char[newlength + 1];
	filename[newlength] = '\0';

	for (uint64_t i = 0; i < newlength; i++)
	{
		filename[i] = array[++BackslashPosition];
	}

	return filename;
}

#pragma endregion Functions
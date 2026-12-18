/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package retro;

import java.io.IOException;
import java.util.*;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Loader for Sharp MZ MZF format
 */
public class SharpMZFLoader extends AbstractProgramWrapperLoader {
	
    private static final String SHARP_MZF_NAME = "Sharp MZ Series (MZF)";
    private static final String MZF_EXTENSION = ".mzf";

    @Override
    public String getName() {
        return SHARP_MZF_NAME;
    }

    // lower numbers have higher priority
    // 50 seems to be standard, raw uses 100
    // RetroGhidra Loaders that don't have magic numbers should use 60
    @Override
    public int getTierPriority() {
        return 60;
    }

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();
		
		// Check file extension
        var fname = provider.getName();
        if (fname.indexOf('.') < 0) return loadSpecs;
        var ext = fname.substring(fname.lastIndexOf('.'));
        if (!ext.equalsIgnoreCase(MZF_EXTENSION)) return loadSpecs;		
		
		// check that the type isn't something funky - only load types 00 and 01
		BinaryReader reader = new BinaryReader(provider, true);
		
		var type = reader.readNextByte();
		if (type < 2)
		{
			loadSpecs.add(new LoadSpec(this, 0, new LanguageCompilerSpecPair("z80:LE:16:default", "default"), true));
		}
		
		return loadSpecs;
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
            throws CancelledException, IOException {

        ByteProvider provider = settings.provider();
        TaskMonitor monitor = settings.monitor();

		// Read the file
		BinaryReader reader = new BinaryReader(provider, true);
		FlatProgramAPI api = new FlatProgramAPI(program, monitor);
		
		var size = reader.readByte(18) + (reader.readByte(19)*256);
		var load = reader.readByte(20) + (reader.readByte(21)*256);
		var exec = reader.readByte(22) + (reader.readByte(23)*256);
		var data = reader.readByteArray(128, size);
		
		// Now we have it loaded - it's time to create some objects
		try {
			var block = api.createMemoryBlock("RAM", api.toAddr(load), data, false);
			block.setExecute(true);
			
			if (exec >= load && exec <= load + size) {
				// PC is in the area we loaded, so set it to exec
				api.addEntryPoint(api.toAddr(exec));
			}
	
		} catch (Exception e) {
			Msg.error(this, e.getMessage());
		}
		
	}

}
